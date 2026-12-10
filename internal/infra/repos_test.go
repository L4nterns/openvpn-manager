package infra

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSettingsRepositoryLoadOrQuarantineCorruptVsIOError(t *testing.T) {
	t.Parallel()

	// 1. Malformed JSON syntax -> quarantined and reset to defaults.
	{
		dir := t.TempDir()
		repo := &SettingsRepository{Path: filepath.Join(dir, "settings.json"), ACL: &NoopACLManager{}}
		if err := os.WriteFile(repo.Path, []byte("{not-json"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, quarantined, err := repo.LoadOrQuarantine(filepath.Join(dir, "backup"), false)
		if err != nil || quarantined == "" || got.ProfileName != DefaultServerSettings().ProfileName {
			t.Fatalf("expected corrupt JSON quarantined: got=%+v bak=%q err=%v", got, quarantined, err)
		}
		if _, statErr := os.Stat(quarantined); statErr != nil {
			t.Fatalf("quarantined backup missing: %v", statErr)
		}
	}

	// 2. Empty file -> quarantined and reset to defaults.
	{
		dir := t.TempDir()
		repo := &SettingsRepository{Path: filepath.Join(dir, "settings.json"), ACL: &NoopACLManager{}}
		if err := os.WriteFile(repo.Path, []byte("   \n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, quarantined, err := repo.LoadOrQuarantine(filepath.Join(dir, "backup"), false)
		if err != nil || quarantined == "" || got.ProfileName != DefaultServerSettings().ProfileName {
			t.Fatalf("expected empty file quarantined: got=%+v bak=%q err=%v", got, quarantined, err)
		}
	}

	// 3. Oversize / ReadRegularFile error (non-JSON-corruption) -> MUST NOT quarantine or wipe settings.json.
	{
		dir := t.TempDir()
		repo := &SettingsRepository{Path: filepath.Join(dir, "settings.json"), ACL: &NoopACLManager{}}
		oversized := bytes.Repeat([]byte("A"), MaxSettingsJSONBytes+64)
		if err := os.WriteFile(repo.Path, oversized, 0o600); err != nil {
			t.Fatal(err)
		}
		_, quarantined, err := repo.LoadOrQuarantine(filepath.Join(dir, "backup"), false)
		if err == nil || quarantined != "" {
			t.Fatalf("expected ReadRegularFile error returned without quarantine, got quarantined=%q err=%v", quarantined, err)
		}
		after, rerr := os.ReadFile(repo.Path)
		if rerr != nil || !bytes.Equal(after, oversized) {
			t.Fatalf("settings.json must NOT be wiped on non-JSON-syntax ReadRegularFile error")
		}
	}

	// 4. On Unix, chmod 0000 permission error (when non-root) and symlinked backupDir must never wipe settings.json or swallow ErrReparsePoint.
	if runtime.GOOS != "windows" {
		if os.Geteuid() != 0 {
			dir := t.TempDir()
			repo := &SettingsRepository{Path: filepath.Join(dir, "settings.json"), ACL: &NoopACLManager{}}
			if err := repo.Save(ServerSettings{PublicHost: "vpn.keep.example", ProfileName: "corp-vpn"}); err != nil {
				t.Fatal(err)
			}
			origBytes, err := os.ReadFile(repo.Path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(repo.Path, 0o000); err != nil {
				t.Fatal(err)
			}
			_, quarantined, loadErr := repo.LoadOrQuarantine(filepath.Join(dir, "backup"), false)
			_ = os.Chmod(repo.Path, 0o600)
			if loadErr == nil || quarantined != "" {
				t.Fatalf("expected permission error without quarantine, got quarantined=%q err=%v", quarantined, loadErr)
			}
			if after, rerr := os.ReadFile(repo.Path); rerr != nil || !bytes.Equal(after, origBytes) {
				t.Fatal("settings.json must NOT be wiped on permission error")
			}
		}

		dir := t.TempDir()
		repo := &SettingsRepository{Path: filepath.Join(dir, "settings.json"), ACL: &NoopACLManager{}}
		if err := os.WriteFile(repo.Path, []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		realTarget := filepath.Join(dir, "target")
		if err := os.MkdirAll(realTarget, 0o700); err != nil {
			t.Fatal(err)
		}
		symBackup := filepath.Join(dir, "backup-link")
		if err := os.Symlink(realTarget, symBackup); err != nil {
			t.Fatal(err)
		}
		_, quarantined, err := repo.LoadOrQuarantine(symBackup, false)
		if !errors.Is(err, ErrReparsePoint) {
			t.Fatalf("expected ErrReparsePoint propagated for symlinked backupDir, got err=%v quarantined=%q", err, quarantined)
		}
		if after, _ := os.ReadFile(repo.Path); string(after) != "{corrupt" {
			t.Fatal("settings.json must NOT be wiped when backupDir is a symlink")
		}
	}
}

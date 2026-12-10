package infra

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestAutoRenewServerCertIfNeeded(t *testing.T) {
	baseTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := baseTime

	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	for _, d := range []string{cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	paths := RuntimePaths{
		DataDir:   dataDir,
		ConfigDir: cfgDir,
		LogDir:    logDir,
	}

	store := &PKIStore{
		ACL: &NoopACLManager{},
		Now: func() time.Time { return now },
	}
	if _, err := store.InitPKI(paths.PKIDir(), paths.BackupDir(), false); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	if err := store.SyncPKIToConfigDir(paths.PKIDir(), paths.ConfigDir); err != nil {
		t.Fatalf("SyncPKIToConfigDir: %v", err)
	}
	origCA, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "ca.crt"))
	origTA, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "ta.key"))
	origSrvKey, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "server.key"))

	// 1. Fresh 825-day cert -> must NOT renew.
	renewed, _, err := AutoRenewServerCertIfNeeded(store, paths, DefaultCertAutoRenewThreshold)
	if err != nil || renewed {
		t.Fatalf("fresh cert should not auto-renew: renewed=%v err=%v", renewed, err)
	}

	// 2. Advance clock to 15 days left (day 810 of 825) -> MUST auto-renew to 825 days and sync ConfigDir.
	now = baseTime.AddDate(0, 0, 810)
	renewed, detail, err := AutoRenewServerCertIfNeeded(store, paths, DefaultCertAutoRenewThreshold)
	if err != nil || !renewed {
		t.Fatalf("15-day cert must auto-renew: renewed=%v err=%v", renewed, err)
	}
	if !strings.Contains(detail, "已自动轮换") {
		t.Fatalf("unexpected renewal detail: %q", detail)
	}
	summary := store.InspectPKI(paths.PKIDir())
	if !summary.Valid || summary.ServerDaysLeft < 824 || summary.ServerDaysLeft > 826 {
		t.Fatalf("expected renewed cert valid ~825d, got %+v", summary)
	}
	if matched, merr := store.CheckDeployedPKIMatches(paths.PKIDir(), paths.ConfigDir); merr != nil || !matched {
		t.Fatalf("ConfigDir must be synced after auto-renew: matched=%v err=%v", matched, merr)
	}
	newCA, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "ca.crt"))
	newTA, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "ta.key"))
	newSrvKey, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "server.key"))
	if string(origCA) != string(newCA) || string(origTA) != string(newTA) {
		t.Fatal("auto-renew must keep CA and ta.key unchanged")
	}
	if string(origSrvKey) == string(newSrvKey) {
		t.Fatal("auto-renew must rotate server.key")
	}

	// Immediately checking again must NOT renew.
	if r2, _, err := AutoRenewServerCertIfNeeded(store, paths, DefaultCertAutoRenewThreshold); err != nil || r2 {
		t.Fatalf("second check immediately after renew should be no-op: renewed=%v err=%v", r2, err)
	}

	// 3. Advance clock past server.crt expiry (already expired by 5 days while CA is still valid) -> MUST auto-renew.
	now = now.AddDate(0, 0, 830)
	renewed, _, err = AutoRenewServerCertIfNeeded(store, paths, DefaultCertAutoRenewThreshold)
	if err != nil || !renewed {
		t.Fatalf("expired server cert with valid CA must auto-renew: renewed=%v err=%v", renewed, err)
	}
	summary = store.InspectPKI(paths.PKIDir())
	if !summary.Valid || summary.ServerDaysLeft < 824 {
		t.Fatalf("expected renewed cert valid ~825d after expiry recovery, got %+v", summary)
	}

	// 4. Advance clock so CA itself has only 10 days left (day 3640 of 3650).
	// First call renews once clamping server.crt to ca.NotAfter; subsequent calls MUST NOT loop.
	now = baseTime.AddDate(0, 0, 3640)
	renewed, _, err = AutoRenewServerCertIfNeeded(store, paths, DefaultCertAutoRenewThreshold)
	if err != nil || !renewed {
		t.Fatalf("expected one-time clamped renewal near CA end: renewed=%v err=%v", renewed, err)
	}
	summary = store.InspectPKI(paths.PKIDir())
	if !summary.Valid || summary.ServerDaysLeft != 10 {
		t.Fatalf("expected server cert clamped to 10d CA expiry, got %+v", summary)
	}
	// Repeating immediately and 12h later must NOT trigger repeated renewals.
	for _, delta := range []time.Duration{0, 12 * time.Hour, 24 * time.Hour} {
		now = baseTime.AddDate(0, 0, 3640).Add(delta)
		rLoop, _, lerr := AutoRenewServerCertIfNeeded(store, paths, DefaultCertAutoRenewThreshold)
		if lerr != nil || rLoop {
			t.Fatalf("anti-loop check failed at +%v: renewed=%v err=%v", delta, rLoop, lerr)
		}
	}

	// 5. PrunePKIRenewBackups keeps at most maxPKIRenewBackups (5) pki-renew-* dirs and preserves unrelated backups.
	unrelatedBak := filepath.Join(paths.BackupDir(), "pki-20260101-000000-keep01")
	if err := os.MkdirAll(unrelatedBak, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		d := filepath.Join(paths.BackupDir(), "pki-renew-20260101-00000"+string(rune('0'+i))+"-abcdef")
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(d, "marker.txt"), []byte("bak"), 0o600)
		ts := baseTime.Add(time.Duration(i) * time.Minute)
		_ = os.Chtimes(d, ts, ts)
	}
	PrunePKIRenewBackups(paths.BackupDir(), maxPKIRenewBackups)
	entries, err := os.ReadDir(paths.BackupDir())
	if err != nil {
		t.Fatal(err)
	}
	renewCount := 0
	hasUnrelated := false
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "pki-renew-") {
			renewCount++
		}
		if e.Name() == "pki-20260101-000000-keep01" {
			hasUnrelated = true
		}
	}
	if renewCount != maxPKIRenewBackups {
		t.Fatalf("expected %d pki-renew backups retained after prune, got %d", maxPKIRenewBackups, renewCount)
	}
	if !hasUnrelated {
		t.Fatal("PrunePKIRenewBackups must not delete unrelated backup directories")
	}
}

func TestAcquirePKILockMutualExclusionAndSafety(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	acl := &NoopACLManager{}

	release1, err := AcquirePKILockWithACL(dataDir, acl)
	if err != nil {
		t.Fatalf("AcquirePKILockWithACL(1): %v", err)
	}

	acquired2 := make(chan func(), 1)
	err2Ch := make(chan error, 1)
	go func() {
		rel, lerr := AcquirePKILockWithACL(dataDir, acl)
		if lerr != nil {
			err2Ch <- lerr
			return
		}
		acquired2 <- rel
	}()

	select {
	case rel := <-acquired2:
		rel()
		release1()
		t.Fatal("second PKI lock acquired concurrently while first was still held")
	case lerr := <-err2Ch:
		release1()
		t.Fatalf("second PKI lock failed unexpectedly: %v", lerr)
	case <-time.After(150 * time.Millisecond):
		// Expected: second acquirer is blocked while first holds lock.
	}

	release1()
	// Double release must be a safe no-op.
	release1()

	select {
	case rel2 := <-acquired2:
		rel2()
	case lerr := <-err2Ch:
		t.Fatalf("second PKI lock failed after release1: %v", lerr)
	case <-time.After(3 * time.Second):
		t.Fatal("second PKI lock did not acquire after release1")
	}

	// After both releases, dataDir must be cleanly removable with zero open handle residue.
	if err := os.RemoveAll(dataDir); err != nil {
		t.Fatalf("RemoveAll(dataDir) failed after PKI lock release: %v", err)
	}

	// Symlink at .pki.lock must be rejected on Unix.
	if runtime.GOOS != "windows" {
		symDir := filepath.Join(t.TempDir(), "symdata")
		if err := os.MkdirAll(symDir, 0o700); err != nil {
			t.Fatal(err)
		}
		victim := filepath.Join(t.TempDir(), "victim")
		if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, filepath.Join(symDir, PKILockFileName)); err != nil {
			t.Fatal(err)
		}
		if _, err := AcquirePKILockWithACL(symDir, acl); !errors.Is(err, ErrReparsePoint) {
			t.Fatalf("expected ErrReparsePoint on symlinked .pki.lock, got %v", err)
		}
	}
}

func TestAutoRenewServerCertHealsKeyMismatchAndConfigDrift(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	for _, d := range []string{cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	paths := RuntimePaths{
		DataDir:   dataDir,
		ConfigDir: cfgDir,
		LogDir:    logDir,
	}
	store := &PKIStore{
		ACL: &NoopACLManager{},
		Now: func() time.Time { return now },
	}
	if _, err := store.InitPKI(paths.PKIDir(), paths.BackupDir(), false); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	if err := store.SyncPKIToConfigDir(paths.PKIDir(), paths.ConfigDir); err != nil {
		t.Fatalf("SyncPKIToConfigDir: %v", err)
	}

	// 1. Healthy PKI, but ConfigDir/server.crt is missing or stale while ca.crt & ta.key match -> MUST self-heal.
	if err := os.Remove(filepath.Join(cfgDir, "server.crt")); err != nil {
		t.Fatal(err)
	}
	renewed, detail, err := AutoRenewServerCertIfNeeded(store, paths, DefaultCertAutoRenewThreshold)
	if err != nil || !renewed {
		t.Fatalf("expected ConfigDir drift self-heal: renewed=%v detail=%q err=%v", renewed, detail, err)
	}
	if matched, merr := store.CheckDeployedPKIMatches(paths.PKIDir(), cfgDir); merr != nil || !matched {
		t.Fatalf("expected ConfigDir synced after drift heal: matched=%v err=%v", matched, merr)
	}
	if r2, _, err := AutoRenewServerCertIfNeeded(store, paths, DefaultCertAutoRenewThreshold); err != nil || r2 {
		t.Fatalf("subsequent check after ConfigDir heal must be no-op: renewed=%v err=%v", r2, err)
	}

	// 2. Mismatched server.key in pkiDir while server.crt still has 825d -> MUST rotate & heal both pkiDir and ConfigDir.
	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongKeyPEM, err := encodePrivateKeyPEM(wrongKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(paths.PKIDir(), "server.key"), wrongKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	renewed, detail, err = AutoRenewServerCertIfNeeded(store, paths, DefaultCertAutoRenewThreshold)
	if err != nil || !renewed {
		t.Fatalf("expected keypair mismatch auto-repair: renewed=%v detail=%q err=%v", renewed, detail, err)
	}
	if summary := store.InspectPKI(paths.PKIDir()); !summary.Valid {
		t.Fatalf("PKI must be valid after keypair mismatch repair: %+v", summary)
	}
	if matched, merr := store.CheckDeployedPKIMatches(paths.PKIDir(), cfgDir); merr != nil || !matched {
		t.Fatalf("ConfigDir must match PKI after keypair mismatch repair: matched=%v err=%v", matched, merr)
	}

	// 3. Re-initializing PKI (new CA in pkiDir) without Apply MUST NOT push new CA to ConfigDir.
	oldConfigCA, err := os.ReadFile(filepath.Join(cfgDir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InitPKI(paths.PKIDir(), paths.BackupDir(), true); err != nil {
		t.Fatalf("InitPKI(overwrite): %v", err)
	}
	if r3, _, err := AutoRenewServerCertIfNeeded(store, paths, DefaultCertAutoRenewThreshold); err != nil || r3 {
		t.Fatalf("un-applied new CA must never be pushed to ConfigDir: renewed=%v err=%v", r3, err)
	}
	curConfigCA, err := os.ReadFile(filepath.Join(cfgDir, "ca.crt"))
	if err != nil || string(curConfigCA) != string(oldConfigCA) {
		t.Fatal("ConfigDir ca.crt was unexpectedly overwritten by un-applied new CA")
	}
}

type failSyncACL struct {
	NoopACLManager
	failGrantServiceRead *bool
	failLockPrivateFile  *bool
}

func (a *failSyncACL) GrantServiceRead(path string) error {
	if a.failGrantServiceRead != nil && *a.failGrantServiceRead {
		return errors.New("simulated transient config sync ACL error")
	}
	return nil
}

func (a *failSyncACL) LockPrivateFile(path string) error {
	if a.failLockPrivateFile != nil && *a.failLockPrivateFile && filepath.Base(filepath.Dir(path)) == "pki" {
		return errors.New("simulated server.key write/ACL failure")
	}
	return nil
}

func TestAutoRenewClockRollbackGuardAndDeferredBackupPrune(t *testing.T) {
	baseTime := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	now := baseTime

	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	for _, d := range []string{cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	paths := RuntimePaths{
		DataDir:   dataDir,
		ConfigDir: cfgDir,
		LogDir:    logDir,
	}

	failConfigSync := false
	failKeyWrite := false
	store := &PKIStore{
		ACL: &failSyncACL{
			failGrantServiceRead: &failConfigSync,
			failLockPrivateFile:  &failKeyWrite,
		},
		Now: func() time.Time { return now },
	}

	if _, err := store.InitPKI(paths.PKIDir(), paths.BackupDir(), false); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	if err := store.SyncPKIToConfigDir(paths.PKIDir(), paths.ConfigDir); err != nil {
		t.Fatalf("SyncPKIToConfigDir: %v", err)
	}
	origKey, err := os.ReadFile(filepath.Join(paths.PKIDir(), "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	origCrt, err := os.ReadFile(filepath.Join(paths.PKIDir(), "server.crt"))
	if err != nil {
		t.Fatal(err)
	}

	// System clock rolled back before caCert.NotBefore: auto-renew must no-op without modifying healthy PKI.
	now = baseTime.AddDate(-2, 0, 0)
	renewed, detail, err := AutoRenewServerCertIfNeeded(store, paths, DefaultCertAutoRenewThreshold)
	if err != nil || renewed || detail != "" {
		t.Fatalf("expected clock-rollback auto-renew no-op, got renewed=%v detail=%q err=%v", renewed, detail, err)
	}
	if _, err := store.RenewServerCert(paths.PKIDir(), paths.BackupDir()); err == nil || !strings.Contains(err.Error(), "当前系统时间早于 CA 根证书生效时间") {
		t.Fatalf("expected explicit clock-rollback PKIStoreError from RenewServerCert, got %v", err)
	}
	curKey, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "server.key"))
	curCrt, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "server.crt"))
	if string(curKey) != string(origKey) || string(curCrt) != string(origCrt) {
		t.Fatal("clock rollback must never overwrite healthy server.key or server.crt")
	}
	if entries, rerr := os.ReadDir(paths.BackupDir()); rerr == nil && len(entries) != 0 {
		t.Fatalf("clock rollback must not create backups, got %d entries", len(entries))
	}

	// Once NTP restores clock, original PKI remains valid.
	now = baseTime.Add(24 * time.Hour)
	if summary := store.InspectPKI(paths.PKIDir()); !summary.Valid {
		t.Fatalf("expected original PKI still valid after clock recovery, got %+v", summary)
	}

	// Pre-populate 6 pki-renew-* backups and fail SyncPKIToConfigDir:
	// backups must NOT be pruned on error (preserve historical known-good backups on failure).
	if err := os.MkdirAll(paths.BackupDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		d := filepath.Join(paths.BackupDir(), "pki-renew-20260601-00000"+string(rune('0'+i))+"-seed01")
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		ts := baseTime.Add(time.Duration(i) * time.Minute)
		_ = os.Chtimes(d, ts, ts)
	}
	now = baseTime.AddDate(0, 0, 810)
	failConfigSync = true
	renewed, _, err = AutoRenewServerCertIfNeeded(store, paths, DefaultCertAutoRenewThreshold)
	if err == nil || renewed {
		t.Fatalf("expected SyncPKIToConfigDir error, got renewed=%v err=%v", renewed, err)
	}
	countRenewBackups := func() int {
		entries, rerr := os.ReadDir(paths.BackupDir())
		if rerr != nil {
			t.Fatal(rerr)
		}
		n := 0
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "pki-renew-") {
				n++
			}
		}
		return n
	}
	if got := countRenewBackups(); got != 7 {
		t.Fatalf("expected existing backups preserved without pruning on SyncPKIToConfigDir failure (6 seeded + 1 new = 7), got %d", got)
	}

	// Simulate repeated RenewServerCert failures (writing server.key fails AFTER backup creation):
	// failure path must NEVER prune older known-good backups.
	failConfigSync = false
	failKeyWrite = true
	now = baseTime.AddDate(0, 0, 1625) // trigger another renewal window
	for attempt := 0; attempt < 2; attempt++ {
		rFail, _, fErr := AutoRenewServerCertIfNeeded(store, paths, DefaultCertAutoRenewThreshold)
		if fErr == nil || rFail {
			t.Fatalf("attempt %d: expected RenewServerCert write failure, got renewed=%v err=%v", attempt, rFail, fErr)
		}
	}
	if got := countRenewBackups(); got < 9 {
		t.Fatalf("expected backups NOT pruned on RenewServerCert failure (>=9), got %d", got)
	}

	// Once renewal + sync succeeds, old pki-renew-* backups are pruned to maxPKIRenewBackups (5).
	failKeyWrite = false
	renewed, _, err = AutoRenewServerCertIfNeeded(store, paths, DefaultCertAutoRenewThreshold)
	if err != nil || !renewed {
		t.Fatalf("expected successful renewal after transient errors clear: renewed=%v err=%v", renewed, err)
	}
	if got := countRenewBackups(); got != maxPKIRenewBackups {
		t.Fatalf("expected backups pruned to %d strictly after renewal succeeds, got %d", maxPKIRenewBackups, got)
	}
}

func TestAutoRenewServerCertKeyMismatchGuardWhenCALessThan24h(t *testing.T) {
	baseTime := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	now := baseTime

	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	for _, d := range []string{cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	paths := RuntimePaths{DataDir: dataDir, ConfigDir: cfgDir, LogDir: logDir}
	store := &PKIStore{
		ACL: &NoopACLManager{},
		Now: func() time.Time { return now },
	}
	if _, err := store.InitPKI(paths.PKIDir(), paths.BackupDir(), false); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	if err := store.SyncPKIToConfigDir(paths.PKIDir(), paths.ConfigDir); err != nil {
		t.Fatalf("SyncPKIToConfigDir: %v", err)
	}

	// Corrupt server.key so !srvKeyMatched while CA has only 12 hours remaining (< minCertAutoRenewGain).
	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongKeyPEM, err := encodePrivateKeyPEM(wrongKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(paths.PKIDir(), "server.key"), wrongKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// Advance clock to 12 hours before CA expiry.
	now = baseTime.AddDate(0, 0, caValidDays).Add(-12 * time.Hour)
	renewed, detail, err := AutoRenewServerCertIfNeeded(store, paths, DefaultCertAutoRenewThreshold)
	if err != nil || renewed || detail != "" {
		t.Fatalf("expected !srvKeyMatched branch to skip renewal when CA has <24h left, got renewed=%v detail=%q err=%v", renewed, detail, err)
	}
	if entries, rerr := os.ReadDir(paths.BackupDir()); rerr == nil && len(entries) != 0 {
		t.Fatalf("expected no backups created when CA <24h guard prevents renewal, got %d entries", len(entries))
	}
}

func TestAutoRenewPolicyMaintenanceWindowEmergencyCAWarnAndRollback(t *testing.T) {
	if DefaultCertAutoRenewInterval != time.Hour {
		t.Fatalf("DefaultCertAutoRenewInterval = %v, want 1h", DefaultCertAutoRenewInterval)
	}

	loc := time.FixedZone("UTC+8", 8*3600)
	baseLocal := time.Date(2026, 1, 1, 14, 0, 0, 0, loc)
	now := baseLocal

	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	for _, d := range []string{cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	paths := RuntimePaths{DataDir: dataDir, ConfigDir: cfgDir, LogDir: logDir}
	store := &PKIStore{
		ACL: &NoopACLManager{},
		Now: func() time.Time { return now },
	}
	if _, err := store.InitPKI(paths.PKIDir(), paths.BackupDir(), false); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	if err := store.SyncPKIToConfigDir(paths.PKIDir(), paths.ConfigDir); err != nil {
		t.Fatalf("SyncPKIToConfigDir: %v", err)
	}

	origCert, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "server.crt"))
	origKey, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "server.key"))

	// 1. Remaining 15 days (inside 7d < rem <= 30d) at 14:00 local -> DEFERRED outside [03:00, 05:00).
	now = baseLocal.AddDate(0, 0, serverValidDays-15) // 14:00 UTC+8
	res, err := AutoRenewServerCertWithPolicy(store, paths, AutoRenewOptions{
		EnforceMaintenanceWindow: true,
		LocalLocation:            loc,
	})
	if err != nil {
		t.Fatalf("AutoRenewServerCertWithPolicy(15d@14:00): %v", err)
	}
	if res.Renewed || !res.Deferred || res.CAWarning != "" {
		t.Fatalf("expected deferred outside 03:00-05:00 window, got %+v", res)
	}
	if curCert, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "server.crt")); !bytes.Equal(curCert, origCert) {
		t.Fatal("deferred check must not modify server.crt")
	}

	// 2. Remaining 15 days at 03:30 local -> RENEWS inside [03:00, 05:00) and returns BackupDir.
	now = time.Date(now.Year(), now.Month(), now.Day(), 3, 30, 0, 0, loc)
	res, err = AutoRenewServerCertWithPolicy(store, paths, AutoRenewOptions{
		EnforceMaintenanceWindow: true,
		LocalLocation:            loc,
	})
	if err != nil {
		t.Fatalf("AutoRenewServerCertWithPolicy(15d@03:30): %v", err)
	}
	if !res.Renewed || res.Deferred || res.BackupDir == "" {
		t.Fatalf("expected renewal inside 03:00-05:00 window with BackupDir, got %+v", res)
	}
	newCert, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "server.crt"))
	if bytes.Equal(newCert, origCert) {
		t.Fatal("expected server.crt rotated after renewal")
	}

	// 3. RollbackServerCertBackup restores original server.crt + server.key into both pkiDir and configDir.
	origRollbackNow := rollbackNowFn
	rollbackNowFn = func() time.Time { return now }
	t.Cleanup(func() { rollbackNowFn = origRollbackNow })
	if err := RollbackServerCertBackup(paths.PKIDir(), paths.ConfigDir, res.BackupDir); err != nil {
		t.Fatalf("RollbackServerCertBackup: %v", err)
	}
	if curCert, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "server.crt")); !bytes.Equal(curCert, origCert) {
		t.Fatal("RollbackServerCertBackup did not restore pki/server.crt")
	}
	if curKey, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "server.key")); !bytes.Equal(curKey, origKey) {
		t.Fatal("RollbackServerCertBackup did not restore pki/server.key")
	}
	if cfgCert, _ := os.ReadFile(filepath.Join(paths.ConfigDir, "server.crt")); !bytes.Equal(cfgCert, origCert) {
		t.Fatal("RollbackServerCertBackup did not restore config/server.crt")
	}
	if cfgKey, _ := os.ReadFile(filepath.Join(paths.ConfigDir, "server.key")); !bytes.Equal(cfgKey, origKey) {
		t.Fatal("RollbackServerCertBackup did not restore config/server.key")
	}

	// 4. Remaining 5 days (<= 7d emergency) at 14:00 local -> RENEWS IMMEDIATELY outside maintenance window!
	now = baseLocal.AddDate(0, 0, serverValidDays-5) // 14:00 UTC+8
	res, err = AutoRenewServerCertWithPolicy(store, paths, AutoRenewOptions{
		EnforceMaintenanceWindow: true,
		LocalLocation:            loc,
	})
	if err != nil {
		t.Fatalf("AutoRenewServerCertWithPolicy(5d@14:00): %v", err)
	}
	if !res.Renewed || res.Deferred {
		t.Fatalf("expected <=7d emergency cert to renew immediately outside maintenance window, got %+v", res)
	}

	// 5. CA <= 90 days remaining populates CAWarning even when server cert is healthy (>30d left).
	now = baseLocal.AddDate(0, 0, caValidDays-45) // 45 days before CA expiry
	res, err = AutoRenewServerCertWithPolicy(store, paths, AutoRenewOptions{
		EnforceMaintenanceWindow: true,
		LocalLocation:            loc,
	})
	if err != nil {
		t.Fatalf("AutoRenewServerCertWithPolicy(CA 45d): %v", err)
	}
	if !strings.Contains(res.CAWarning, "CA 根证书") || !strings.Contains(res.CAWarning, "剩余") {
		t.Fatalf("expected CA <=90d warning with remaining days, got %q", res.CAWarning)
	}

	// 6. CA expired populates CAWarning and skips renewal cleanly.
	now = baseLocal.AddDate(0, 0, caValidDays+2)
	res, err = AutoRenewServerCertWithPolicy(store, paths, AutoRenewOptions{
		EnforceMaintenanceWindow: true,
		LocalLocation:            loc,
	})
	if err != nil {
		t.Fatalf("AutoRenewServerCertWithPolicy(CA expired): %v", err)
	}
	if res.Renewed || !strings.Contains(res.CAWarning, "已于") {
		t.Fatalf("expected expired CA warning and Renewed=false, got %+v", res)
	}
}

func TestRollbackServerCertBackupGuardsAtomicityAndPruneExclude(t *testing.T) {
	baseTime := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	now := baseTime

	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	for _, d := range []string{cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	paths := RuntimePaths{DataDir: dataDir, ConfigDir: cfgDir, LogDir: logDir}
	store := &PKIStore{
		ACL: &NoopACLManager{},
		Now: func() time.Time { return now },
	}
	if _, err := store.InitPKI(paths.PKIDir(), paths.BackupDir(), false); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	if err := store.SyncPKIToConfigDir(paths.PKIDir(), paths.ConfigDir); err != nil {
		t.Fatalf("SyncPKIToConfigDir: %v", err)
	}

	// Renew at 15 days left so we obtain a valid backup of the original cert.
	now = baseTime.AddDate(0, 0, serverValidDays-15)
	res, err := AutoRenewServerCertWithPolicy(store, paths, AutoRenewOptions{})
	if err != nil || !res.Renewed || res.BackupDir == "" {
		t.Fatalf("AutoRenewServerCertWithPolicy: res=%+v err=%v", res, err)
	}
	newPKICert, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "server.crt"))
	newPKIKey, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "server.key"))
	newCfgCert, _ := os.ReadFile(filepath.Join(paths.ConfigDir, "server.crt"))

	// 1. Expired backup cert MUST be refused cleanly without modifying pkiDir or configDir.
	expiredAt := baseTime.AddDate(0, 0, serverValidDays+2)
	if err := rollbackServerCertBackupUnlocked(&NoopACLManager{}, paths.PKIDir(), paths.ConfigDir, res.BackupDir, expiredAt); err == nil || !strings.Contains(err.Error(), "已过期") {
		t.Fatalf("expected rollback to refuse expired backup cert, got %v", err)
	}
	if cur, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "server.crt")); !bytes.Equal(cur, newPKICert) {
		t.Fatal("refused expired rollback must not alter pki/server.crt")
	}

	// 2. Atomic pkiDir/configDir rollback: if restoring configDir fails, pkiDir is restored back to newPKICert/newPKIKey.
	failCfg := true
	err = rollbackServerCertBackupUnlocked(&failSyncACL{failGrantServiceRead: &failCfg}, paths.PKIDir(), paths.ConfigDir, res.BackupDir, now)
	if err == nil || !strings.Contains(err.Error(), "已恢复 PKI 原状态") {
		t.Fatalf("expected atomic rollback error restoring pkiDir when configDir write fails, got %v", err)
	}
	if curCert, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "server.crt")); !bytes.Equal(curCert, newPKICert) {
		t.Fatal("pki/server.crt was left split from configDir after configDir rollback failure")
	}
	if curKey, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "server.key")); !bytes.Equal(curKey, newPKIKey) {
		t.Fatal("pki/server.key was left split from configDir after configDir rollback failure")
	}
	if curCfg, _ := os.ReadFile(filepath.Join(paths.ConfigDir, "server.crt")); !bytes.Equal(curCfg, newCfgCert) {
		t.Fatal("config/server.crt was corrupted after configDir rollback failure")
	}

	// 3. Concurrent CA rotation (InitPKI overwrite) -> rollback MUST refuse old-CA backup cert!
	if _, err := store.InitPKI(paths.PKIDir(), paths.BackupDir(), true); err != nil {
		t.Fatalf("InitPKI(overwrite): %v", err)
	}
	reinitCert, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "server.crt"))
	if err := rollbackServerCertBackupUnlocked(&NoopACLManager{}, paths.PKIDir(), paths.ConfigDir, res.BackupDir, now); err == nil || !strings.Contains(err.Error(), "CA") {
		t.Fatalf("expected rollback to refuse backup cert signed by previous CA, got %v", err)
	}
	if curCert, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "server.crt")); !bytes.Equal(curCert, reinitCert) {
		t.Fatal("refused cross-CA rollback must not alter re-initialized pki/server.crt")
	}

	// 4. prunePKIRenewBackupsExcluding preserves active excludeName even if other backups have newer timestamps.
	pruneDir := filepath.Join(root, "prune-test")
	if err := os.MkdirAll(pruneDir, 0o700); err != nil {
		t.Fatal(err)
	}
	activeName := "pki-renew-20260101-000000-active"
	activePath := filepath.Join(pruneDir, activeName)
	if err := os.MkdirAll(activePath, 0o700); err != nil {
		t.Fatal(err)
	}
	oldTS := baseTime.Add(-48 * time.Hour)
	_ = os.Chtimes(activePath, oldTS, oldTS)
	for i := 0; i < 6; i++ {
		d := filepath.Join(pruneDir, "pki-renew-20260602-00000"+string(rune('0'+i))+"-newer")
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		ts := baseTime.Add(time.Duration(i+1) * time.Hour)
		_ = os.Chtimes(d, ts, ts)
	}
	prunePKIRenewBackupsExcluding(pruneDir, maxPKIRenewBackups, activeName)
	if _, err := os.Lstat(activePath); err != nil {
		t.Fatalf("expected active renewal backup %s preserved despite older modtime: %v", activeName, err)
	}
	entries, err := os.ReadDir(pruneDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != maxPKIRenewBackups {
		t.Fatalf("expected %d backups remaining after prune, got %d", maxPKIRenewBackups, len(entries))
	}
}

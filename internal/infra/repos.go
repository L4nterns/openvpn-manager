package infra

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/version"
)

const MaxSettingsJSONBytes = 256 * 1024

type AccountRepository struct {
	CSVPath string
	ACL     ACLManager
}

func (r *AccountRepository) acl() ACLManager {
	if r != nil && r.ACL != nil {
		return r.ACL
	}
	return NewSystemACLManager()
}

func (r *AccountRepository) ListAll() ([]domain.Account, error) {
	if err := CheckNotReparsePoint(r.CSVPath); err != nil {
		return nil, err
	}
	data, err := ReadRegularFile(r.CSVPath, domain.MaxUsersCSVBytes)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return []domain.Account{}, nil
		}
		return nil, &domain.AccountStoreError{Message: fmt.Sprintf("读取账号表失败 %s：%v", r.CSVPath, err)}
	}
	accounts, err := domain.ParseUsersCSV(bytes.NewReader(data))
	if err != nil {
		return nil, &domain.AccountStoreError{Message: fmt.Sprintf("解析 users.csv 失败：%v", err)}
	}
	if err := domain.ValidateAccountsForStore(accounts); err != nil {
		return nil, err
	}
	return accounts, nil
}

func (r *AccountRepository) SaveAll(accounts []domain.Account) error {
	encoded, err := domain.EncodeUsersCSV(accounts)
	if err != nil {
		return err
	}
	return AtomicWriteBytes(r.CSVPath, encoded, 0o600, r.acl().GrantServiceRead)
}

// ReconcileCCD idempotently renders ccd/<username> files from accounts and deletes orphan files.
func (r *AccountRepository) ReconcileCCD(accounts []domain.Account, vpnNetwork, ccdDir string) error {
	desired, err := domain.BuildCCDMap(accounts, vpnNetwork)
	if err != nil {
		return err
	}
	resolvedCCD, err := EnsureManagedServerDir(ccdDir)
	if err != nil {
		return err
	}

	for username, content := range desired {
		target := filepath.Join(resolvedCCD, username)
		if err := CheckNotReparsePoint(target); err != nil {
			return err
		}
		if existing, readErr := ReadRegularFile(target, 64*1024); readErr == nil && string(existing) == content {
			// Exact bytes already match and passed fast non-reparse, single-link verification.
			continue
		}
		if err := AtomicWriteText(target, content, 0o600, func(tmpPath string) error {
			return lockServiceReadFast(r.acl(), tmpPath)
		}); err != nil {
			return err
		}
	}

	desiredLower := make(map[string]struct{}, len(desired))
	for u := range desired {
		desiredLower[strings.ToLower(u)] = struct{}{}
	}

	entries, err := os.ReadDir(resolvedCCD)
	if err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("遍历 CCD 目录失败 %s：%v", resolvedCCD, err), Cause: err}
	}
	for _, entry := range entries {
		full := filepath.Join(resolvedCCD, entry.Name())
		rp, err := IsReparsePoint(full)
		if err != nil {
			return err
		}
		if rp {
			return &EnvironmentError{Message: fmt.Sprintf("CCD 目录内检测到符号链接或重解析点：%s", full), Cause: ErrReparsePoint}
		}
		if strings.HasPrefix(entry.Name(), ".") && strings.HasSuffix(entry.Name(), ".tmp") {
			continue
		}
		if entry.Type().IsRegular() {
			if _, keep := desiredLower[strings.ToLower(entry.Name())]; !keep {
				if err := os.Remove(full); err != nil {
					return &EnvironmentError{Message: fmt.Sprintf("清理孤儿 CCD 文件失败 %s：%v", full, err), Cause: err}
				}
			}
		}
	}
	return nil
}

type ServerSettings struct {
	OpenVPNDir  string `json:"openvpn_dir"`
	PublicHost  string `json:"public_host"`
	ProfileName string `json:"profile_name"`
}

func DefaultServerSettings() ServerSettings {
	return ServerSettings{
		ProfileName: version.DefaultProfileName,
	}
}

type SettingsRepository struct {
	Path string
	ACL  ACLManager
}

func (r *SettingsRepository) acl() ACLManager {
	if r != nil && r.ACL != nil {
		return r.ACL
	}
	return NewSystemACLManager()
}

var errSettingsCorrupt = errors.New("settings json corrupt")

func (r *SettingsRepository) Load() (ServerSettings, error) {
	if err := CheckNotReparsePoint(r.Path); err != nil {
		return DefaultServerSettings(), err
	}
	raw, err := ReadRegularFile(r.Path, MaxSettingsJSONBytes)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return DefaultServerSettings(), nil
		}
		return DefaultServerSettings(), &EnvironmentError{Message: fmt.Sprintf("读取设置文件失败 %s：%v", r.Path, err), Cause: err}
	}
	// Strip optional UTF-8 BOM if externally edited.
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	if len(bytes.TrimSpace(raw)) == 0 {
		return DefaultServerSettings(), &EnvironmentError{Message: fmt.Sprintf("设置文件为空：%s", r.Path), Cause: errSettingsCorrupt}
	}

	var s ServerSettings
	if err := json.Unmarshal(raw, &s); err != nil {
		return DefaultServerSettings(), &EnvironmentError{
			Message: fmt.Sprintf("设置文件 JSON 损坏 %s：%v", r.Path, err),
			Cause:   fmt.Errorf("%w: %w", errSettingsCorrupt, err),
		}
	}
	s.OpenVPNDir = strings.TrimSpace(s.OpenVPNDir)
	s.PublicHost = strings.TrimSpace(s.PublicHost)
	if strings.TrimSpace(s.ProfileName) == "" {
		s.ProfileName = version.DefaultProfileName
	} else {
		validName, err := domain.ValidateProfileName(s.ProfileName)
		if err != nil {
			return DefaultServerSettings(), &EnvironmentError{
				Message: fmt.Sprintf("设置文件 profile_name 无效：%v", err),
				Cause:   fmt.Errorf("%w: %w", errSettingsCorrupt, err),
			}
		}
		s.ProfileName = validName
	}
	return s, nil
}

// LoadOrQuarantine loads settings.json, quarantining corrupt JSON into backupDir before resetting.
// Transient I/O, permission, or sharing errors are returned directly without wiping settings.json,
// and reparse-point errors on settings.json or backupDir are never swallowed.
func (r *SettingsRepository) LoadOrQuarantine(backupDir string, lockBackup bool) (ServerSettings, string, error) {
	s, err := r.Load()
	if err == nil {
		return s, "", nil
	}
	if errors.Is(err, ErrReparsePoint) || !errors.Is(err, errSettingsCorrupt) {
		return DefaultServerSettings(), "", err
	}
	if err := CheckNotReparsePoint(backupDir); err != nil {
		return DefaultServerSettings(), "", err
	}
	info, statErr := os.Lstat(r.Path)
	if statErr != nil || !info.Mode().IsRegular() {
		return DefaultServerSettings(), "", err
	}

	var lockFn func(string) error
	if lockBackup {
		lockFn = r.acl().LockPrivateDir
	}
	quarantined, bErr := BackupPath(r.Path, backupDir, "settings.json.corrupt", lockFn)
	if bErr != nil {
		return DefaultServerSettings(), "", bErr
	}
	reset := DefaultServerSettings()
	if saveErr := r.Save(reset); saveErr != nil {
		return reset, quarantined, saveErr
	}
	return reset, quarantined, nil
}

func (r *SettingsRepository) Save(s ServerSettings) error {
	profile := version.DefaultProfileName
	if strings.TrimSpace(s.ProfileName) != "" {
		valid, err := domain.ValidateProfileName(s.ProfileName)
		if err != nil {
			return err
		}
		profile = valid
	}
	payload := ServerSettings{
		OpenVPNDir:  strings.TrimSpace(s.OpenVPNDir),
		PublicHost:  strings.TrimSpace(s.PublicHost),
		ProfileName: profile,
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return AtomicWriteBytes(r.Path, raw, 0o600, r.acl().LockPrivateFile)
}

type LogTailer struct {
	Path   string
	offset int64
}

func NewLogTailer(path string) *LogTailer {
	t := &LogTailer{Path: path}
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
		t.offset = info.Size()
	}
	return t
}

func (t *LogTailer) ReadNew(maxBytes int64) (string, error) {
	chunk, next, err := ReadLogSince(t.Path, t.offset, maxBytes)
	if err != nil {
		return "", err
	}
	t.offset = next
	return chunk, nil
}

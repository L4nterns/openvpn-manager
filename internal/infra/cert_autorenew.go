package infra

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// DefaultCertAutoRenewThreshold triggers automatic server certificate renewal
	// when the server leaf certificate has <= 30 days left (including already expired).
	DefaultCertAutoRenewThreshold = 30 * 24 * time.Hour

	// DefaultCertAutoRenewEmergencyThreshold bypasses the local maintenance window
	// and renews immediately when the server leaf certificate has <= 7 days remaining.
	DefaultCertAutoRenewEmergencyThreshold = 7 * 24 * time.Hour

	// DefaultCAExpiryWarningThreshold triggers a daily warning in server.log when
	// the CA root certificate has <= 90 days remaining or has already expired.
	DefaultCAExpiryWarningThreshold = 90 * 24 * time.Hour

	// DefaultCertAutoRenewInterval is how often the background service daemon inspects
	// certificate expiry while supervising OpenVPN.
	DefaultCertAutoRenewInterval = 1 * time.Hour

	// DefaultCertMaintenanceWindowStartHour and DefaultCertMaintenanceWindowEndHour define
	// the local-time maintenance window [03:00, 05:00) for non-emergency (7d, 30d] renewals.
	DefaultCertMaintenanceWindowStartHour = 3
	DefaultCertMaintenanceWindowEndHour   = 5

	minCertAutoRenewGain = 24 * time.Hour
	maxPKIRenewBackups   = 5
)

// AutoRenewOptions controls maintenance-window gating, emergency rescue threshold,
// and CA expiry warning checks during AutoRenewServerCertWithPolicy.
type AutoRenewOptions struct {
	Threshold                time.Duration
	EmergencyThreshold       time.Duration
	CAWarningThreshold       time.Duration
	EnforceMaintenanceWindow bool
	WindowStartHour          int
	WindowEndHour            int
	LocalLocation            *time.Location
}

// AutoRenewResult captures the outcome of AutoRenewServerCertWithPolicy.
type AutoRenewResult struct {
	Renewed   bool
	Detail    string
	BackupDir string
	CAWarning string
	Deferred  bool
}

func healConfigDirServerPKIIfDrifted(store *PKIStore, pkiDir, configDir string, caCertBytes, taKeyBytesRaw, srvCertBytes, srvKeyBytes []byte) (bool, string, error) {
	info, err := os.Lstat(configDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, "", nil
		}
		return false, "", err
	}
	if !info.IsDir() {
		return false, "", nil
	}

	cfgCABytes, err := ReadRegularFile(filepath.Join(configDir, "ca.crt"), 64*1024)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, "", nil
		}
		return false, "", err
	}
	cfgTABytes, err := ReadRegularFile(filepath.Join(configDir, "ta.key"), 64*1024)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, "", nil
		}
		return false, "", err
	}
	if !bytes.Equal(cfgCABytes, caCertBytes) || !bytes.Equal(cfgTABytes, taKeyBytesRaw) {
		return false, "", nil
	}

	needSync := false
	cfgSrvCertBytes, err := ReadRegularFile(filepath.Join(configDir, "server.crt"), 64*1024)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			needSync = true
		} else {
			return false, "", err
		}
	} else if !bytes.Equal(cfgSrvCertBytes, srvCertBytes) {
		needSync = true
	}

	if !needSync {
		cfgSrvKeyBytes, err := ReadRegularFile(filepath.Join(configDir, "server.key"), 64*1024)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				needSync = true
			} else {
				return false, "", err
			}
		} else if !bytes.Equal(cfgSrvKeyBytes, srvKeyBytes) {
			needSync = true
		}
	}

	if !needSync {
		return false, "", nil
	}
	if err := store.SyncPKIToConfigDir(pkiDir, configDir); err != nil {
		return false, "", err
	}
	return true, "检测到配置目录服务端证书或私钥与 PKI 不一致，已自动重新同步以恢复一致状态", nil
}

func buildCAExpiryWarning(caCert *x509.Certificate, now time.Time, threshold time.Duration, loc *time.Location) string {
	if caCert == nil {
		return ""
	}
	if loc == nil {
		loc = time.Local
	}
	if threshold <= 0 {
		threshold = DefaultCAExpiryWarningThreshold
	}
	expiryDate := caCert.NotAfter.In(loc).Format("2006-01-02")
	remaining := caCert.NotAfter.Sub(now)
	if remaining <= 0 {
		return fmt.Sprintf("警告：CA 根证书已于 %s 过期，服务端证书将无法自动续签，请尽快规划重建 PKI 并重新分发客户端配置文件。", expiryDate)
	}
	if remaining > threshold {
		return ""
	}
	daysLeft := int(remaining / (24 * time.Hour))
	if daysLeft <= 0 {
		return fmt.Sprintf("警告：CA 根证书将于 %s 到期（不足 24 小时），请立即规划重建 PKI 并重新分发客户端配置文件。", expiryDate)
	}
	return fmt.Sprintf("警告：CA 根证书将于 %s 到期（剩余 %d 天），请提前规划重建 PKI 并重新分发客户端配置文件。", expiryDate, daysLeft)
}

func inMaintenanceWindow(localTime time.Time, startHour, endHour int) bool {
	h := localTime.Hour()
	if startHour == endHour {
		return true
	}
	if startHour < endHour {
		return h >= startHour && h < endHour
	}
	return h >= startHour || h < endHour
}

var rollbackNowFn = time.Now

func rollbackServerCertBackupUnlocked(acl ACLManager, pkiDir, configDir, backupDir string, now time.Time) error {
	return rollbackServerCertBackupUnlockedWithPolicy(acl, pkiDir, configDir, backupDir, now, false)
}

func rollbackServerCertBackupUnlockedWithPolicy(acl ACLManager, pkiDir, configDir, backupDir string, now time.Time, allowExpired bool) error {
	if strings.TrimSpace(pkiDir) == "" || strings.TrimSpace(backupDir) == "" {
		return &PKIStoreError{Message: "回滚服务端证书缺少 PKI 或备份目录路径。"}
	}
	if err := CheckNotReparsePoint(pkiDir); err != nil {
		return err
	}
	if err := CheckNotReparsePoint(backupDir); err != nil {
		return err
	}
	if strings.TrimSpace(configDir) != "" {
		if err := CheckNotReparsePoint(configDir); err != nil {
			return err
		}
	}
	bakCertPath := filepath.Join(backupDir, "server.crt")
	bakKeyPath := filepath.Join(backupDir, "server.key")
	bakCertBytes, err := ReadRegularFile(bakCertPath, 64*1024)
	if err != nil {
		return &PKIStoreError{Message: fmt.Sprintf("读取备份服务端证书失败：%v", err), Cause: err}
	}
	bakKeyBytes, err := ReadRegularFile(bakKeyPath, 64*1024)
	if err != nil {
		return &PKIStoreError{Message: fmt.Sprintf("读取备份服务端私钥失败：%v", err), Cause: err}
	}
	bakCert, err := parseCertPEM(bakCertBytes)
	if err != nil {
		return err
	}
	bakKey, err := parseECDSAPrivateKeyPEM(bakKeyBytes)
	if err != nil {
		return err
	}
	if !bakKey.PublicKey.Equal(bakCert.PublicKey) {
		return &PKIStoreError{Message: "备份目录中的 server.key 与 server.crt 公私钥不匹配，拒绝回滚。"}
	}
	if now.IsZero() {
		now = rollbackNowFn().UTC()
	} else {
		now = now.UTC()
	}
	if !allowExpired && !now.Before(bakCert.NotAfter) {
		return &PKIStoreError{Message: "备份目录中的服务端证书已过期，拒绝回滚。"}
	}
	curCACertBytes, err := ReadRegularFile(filepath.Join(pkiDir, "ca.crt"), 64*1024)
	if err != nil {
		return &PKIStoreError{Message: fmt.Sprintf("读取当前 PKI CA 根证书失败，拒绝回滚：%v", err), Cause: err}
	}
	curCACert, err := parseCertPEM(curCACertBytes)
	if err != nil {
		return &PKIStoreError{Message: fmt.Sprintf("解析当前 PKI CA 根证书失败，拒绝回滚：%v", err), Cause: err}
	}
	roots := x509.NewCertPool()
	roots.AddCert(curCACert)
	verifyTime := now
	if allowExpired && !now.Before(bakCert.NotAfter) {
		verifyTime = bakCert.NotBefore
		if curCACert.NotBefore.After(verifyTime) {
			verifyTime = curCACert.NotBefore
		}
	}
	if _, err := bakCert.Verify(x509.VerifyOptions{
		DNSName:     "server",
		Roots:       roots,
		CurrentTime: verifyTime,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return &PKIStoreError{Message: fmt.Sprintf("备份服务端证书与当前 CA 根证书链不匹配或已失效，拒绝回滚：%v", err), Cause: err}
	}

	if acl == nil {
		if IsCurrentProcessAdmin() {
			acl = NewSystemACLManager()
		} else {
			acl = &NoopACLManager{}
		}
	}

	restorePair := func(dir string, hook func(string) error) error {
		if _, err := EnsureManagedServerDir(dir); err != nil {
			return err
		}
		pair := []string{"server.key", "server.crt"}
		snaps, snapErr := snapshotPKIFiles(dir, pair)
		if snapErr != nil {
			return snapErr
		}
		written := make([]string, 0, 2)
		for _, item := range []struct {
			name string
			data []byte
		}{
			{"server.key", bakKeyBytes},
			{"server.crt", bakCertBytes},
		} {
			if err := AtomicWriteBytes(filepath.Join(dir, item.name), item.data, 0o600, hook); err != nil {
				rollbackPKIFiles(dir, written, snaps, hook)
				return err
			}
			written = append(written, item.name)
		}
		return nil
	}

	pair := []string{"server.key", "server.crt"}
	pkiOrigSnaps, snapErr := snapshotPKIFiles(pkiDir, pair)
	if snapErr != nil {
		return &PKIStoreError{Message: snapErr.Error(), Cause: snapErr}
	}
	if err := restorePair(pkiDir, acl.LockPrivateFile); err != nil {
		return &PKIStoreError{Message: fmt.Sprintf("回滚 PKI 目录服务端证书失败：%v", err), Cause: err}
	}
	if strings.TrimSpace(configDir) != "" {
		if err := restorePair(configDir, acl.GrantServiceRead); err != nil {
			rollbackPKIFiles(pkiDir, pair, pkiOrigSnaps, acl.LockPrivateFile)
			return &PKIStoreError{Message: fmt.Sprintf("回滚配置目录服务端证书失败（已恢复 PKI 原状态）：%v", err), Cause: err}
		}
	}
	return nil
}

// RollbackServerCertBackup atomically restores server.crt and server.key from backupDir
// back into pkiDir and (when non-empty) configDir after verifying key/certificate matching,
// certificate validity (not expired), and trust under the current pkiDir/ca.crt.
func RollbackServerCertBackup(pkiDir, configDir, backupDir string) error {
	var acl ACLManager
	if IsCurrentProcessAdmin() {
		acl = NewSystemACLManager()
	} else {
		acl = &NoopACLManager{}
	}
	lockBase := filepath.Dir(filepath.Clean(pkiDir))
	if lockBase != "" && lockBase != "." && lockBase != string(filepath.Separator) {
		if info, err := os.Lstat(lockBase); err == nil && info.IsDir() {
			releaseLock, lerr := AcquirePKILockWithACL(lockBase, acl)
			if lerr != nil {
				return lerr
			}
			defer releaseLock()
		}
	}
	return rollbackServerCertBackupUnlocked(acl, pkiDir, configDir, backupDir, rollbackNowFn().UTC())
}

// AutoRenewServerCertIfNeeded checks whether the server leaf certificate is within
// threshold of expiry (or already expired / mismatched with server.key) while the CA
// remains valid, renews it in-place (keeping CA and ta.key unchanged so distributed
// clients need no update), syncs deployed PKI files into paths.ConfigDir, and prunes
// old pki-renew-* backups. When PKI is healthy, it also heals ConfigDir drift if
// ConfigDir/ca.crt and ConfigDir/ta.key already match PKI.
//
// When the CA itself is near expiry and re-issuing would extend server.crt by less
// than 24 hours, it skips renewal to avoid a repeated-renewal loop.
func AutoRenewServerCertIfNeeded(store *PKIStore, paths RuntimePaths, threshold time.Duration) (renewed bool, detail string, err error) {
	res, err := AutoRenewServerCertWithPolicy(store, paths, AutoRenewOptions{
		Threshold:                threshold,
		EnforceMaintenanceWindow: false,
	})
	return res.Renewed, res.Detail, err
}

// AutoRenewServerCertWithPolicy inspects CA/server certificates with maintenance-window gating
// (03:00–05:00 local time for 7d < remaining <= 30d, immediate rescue for <= 7d / expired / key mismatch),
// reports CA <= 90d warnings, rolls back on sync failure, and returns the created backup directory.
func AutoRenewServerCertWithPolicy(store *PKIStore, paths RuntimePaths, opts AutoRenewOptions) (AutoRenewResult, error) {
	var res AutoRenewResult
	if store == nil {
		store = &PKIStore{ACL: NewSystemACLManager()}
	}
	threshold := opts.Threshold
	if threshold <= 0 {
		threshold = DefaultCertAutoRenewThreshold
	}
	emergencyThreshold := opts.EmergencyThreshold
	if emergencyThreshold <= 0 {
		emergencyThreshold = DefaultCertAutoRenewEmergencyThreshold
	}
	caWarnThreshold := opts.CAWarningThreshold
	if caWarnThreshold <= 0 {
		caWarnThreshold = DefaultCAExpiryWarningThreshold
	}
	winStart := opts.WindowStartHour
	winEnd := opts.WindowEndHour
	if winStart == 0 && winEnd == 0 {
		winStart = DefaultCertMaintenanceWindowStartHour
		winEnd = DefaultCertMaintenanceWindowEndHour
	}
	loc := opts.LocalLocation
	if loc == nil {
		loc = time.Local
	}

	pkiDir := paths.PKIDir()
	if strings.TrimSpace(paths.DataDir) == "" || strings.TrimSpace(pkiDir) == "" || strings.TrimSpace(paths.ConfigDir) == "" {
		return res, nil
	}
	if err := CheckNotReparsePoint(paths.DataDir); err != nil {
		return res, err
	}
	if err := CheckNotReparsePoint(pkiDir); err != nil {
		return res, err
	}
	if err := CheckNotReparsePoint(paths.ConfigDir); err != nil {
		return res, err
	}
	if _, err := os.Lstat(paths.DataDir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return res, nil
		}
		return res, err
	}
	if _, err := os.Lstat(pkiDir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return res, nil
		}
		return res, err
	}

	releaseLock, err := AcquirePKILockWithACL(paths.DataDir, store.acl())
	if err != nil {
		return res, err
	}
	defer releaseLock()

	if err := CheckNotReparsePoint(pkiDir); err != nil {
		return res, err
	}
	if err := CheckNotReparsePoint(paths.ConfigDir); err != nil {
		return res, err
	}

	caKeyBytes, err := ReadRegularFile(filepath.Join(pkiDir, "ca.key"), 64*1024)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return res, nil
		}
		return res, err
	}
	caCertBytes, err := ReadRegularFile(filepath.Join(pkiDir, "ca.crt"), 64*1024)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return res, nil
		}
		return res, err
	}
	srvCertBytes, err := ReadRegularFile(filepath.Join(pkiDir, "server.crt"), 64*1024)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return res, nil
		}
		return res, err
	}
	taKeyBytesRaw, err := ReadRegularFile(filepath.Join(pkiDir, "ta.key"), 64*1024)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return res, nil
		}
		return res, err
	}
	if err := validateOpenVPNStaticKeyV1(string(taKeyBytesRaw)); err != nil {
		return res, err
	}

	caKey, err := parseECDSAPrivateKeyPEM(caKeyBytes)
	if err != nil {
		return res, err
	}
	caCert, err := parseCertPEM(caCertBytes)
	if err != nil {
		return res, err
	}
	if !caCert.IsCA || !caKey.PublicKey.Equal(caCert.PublicKey) {
		return res, nil
	}
	srvCert, err := parseCertPEM(srvCertBytes)
	if err != nil {
		return res, err
	}

	nowLocal := store.now().In(loc)
	now := nowLocal.UTC()
	res.CAWarning = buildCAExpiryWarning(caCert, now, caWarnThreshold, loc)

	// If ConfigDir already holds a different CA or ta.key (e.g. a newly initialized PKI awaiting explicit Apply),
	// never auto-push that un-applied CA/ta.key into the live ConfigDir.
	if cfgCABytes, err := ReadRegularFile(filepath.Join(paths.ConfigDir, "ca.crt"), 64*1024); err == nil {
		if !bytes.Equal(cfgCABytes, caCertBytes) {
			return res, nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return res, err
	}
	if cfgTABytes, err := ReadRegularFile(filepath.Join(paths.ConfigDir, "ta.key"), 64*1024); err == nil {
		if !bytes.Equal(cfgTABytes, taKeyBytesRaw) {
			return res, nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return res, err
	}

	srvKeyBytes, srvKeyErr := ReadRegularFile(filepath.Join(pkiDir, "server.key"), 64*1024)
	if srvKeyErr != nil && !errors.Is(srvKeyErr, fs.ErrNotExist) {
		if errors.Is(srvKeyErr, ErrReparsePoint) {
			return res, srvKeyErr
		}
	}
	srvKeyMatched := false
	if srvKeyErr == nil {
		if srvKey, kerr := parseECDSAPrivateKeyPEM(srvKeyBytes); kerr == nil && srvKey.PublicKey.Equal(srvCert.PublicKey) {
			srvKeyMatched = true
		}
	}

	if now.Before(caCert.NotBefore) || !now.Before(caCert.NotAfter) || caCert.NotAfter.Sub(now) < time.Minute {
		return res, nil
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	_, verifyErr := srvCert.Verify(x509.VerifyOptions{
		DNSName:     "server",
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})

	projectedNotAfter := now.AddDate(0, 0, serverValidDays)
	if projectedNotAfter.After(caCert.NotAfter) {
		projectedNotAfter = caCert.NotAfter
	}

	remaining := srvCert.NotAfter.Sub(now)
	if srvKeyMatched && verifyErr == nil {
		if remaining > threshold {
			healed, hDetail, hErr := healConfigDirServerPKIIfDrifted(store, pkiDir, paths.ConfigDir, caCertBytes, taKeyBytesRaw, srvCertBytes, srvKeyBytes)
			res.Renewed = healed
			res.Detail = hDetail
			return res, hErr
		}
		effectiveBaseline := srvCert.NotAfter
		if effectiveBaseline.Before(now) {
			effectiveBaseline = now
		}
		if projectedNotAfter.Sub(effectiveBaseline) < minCertAutoRenewGain {
			healed, hDetail, hErr := healConfigDirServerPKIIfDrifted(store, pkiDir, paths.ConfigDir, caCertBytes, taKeyBytesRaw, srvCertBytes, srvKeyBytes)
			res.Renewed = healed
			res.Detail = hDetail
			return res, hErr
		}
		if opts.EnforceMaintenanceWindow && remaining > emergencyThreshold && !inMaintenanceWindow(nowLocal, winStart, winEnd) {
			healed, hDetail, hErr := healConfigDirServerPKIIfDrifted(store, pkiDir, paths.ConfigDir, caCertBytes, taKeyBytesRaw, srvCertBytes, srvKeyBytes)
			res.Renewed = healed
			res.Detail = hDetail
			res.Deferred = true
			return res, hErr
		}
	} else {
		// Guard both expired/unverified certs and !srvKeyMatched against repeated renewal loops
		// when the CA itself has less than 24 hours remaining.
		if projectedNotAfter.Sub(now) < minCertAutoRenewGain {
			return res, nil
		}
	}

	oldExpiryStr := srvCert.NotAfter.In(loc).Format("2006-01-02")
	backupPath, err := store.RenewServerCert(pkiDir, paths.BackupDir())
	if err != nil {
		return res, err
	}
	if err := store.SyncPKIToConfigDir(pkiDir, paths.ConfigDir); err != nil {
		if backupPath != "" {
			if rbErr := rollbackServerCertBackupUnlockedWithPolicy(store.acl(), pkiDir, paths.ConfigDir, backupPath, now, true); rbErr != nil {
				return res, fmt.Errorf("同步续签后服务端证书至配置目录失败（回滚旧证书亦失败：%v）：%w", rbErr, err)
			}
			return res, fmt.Errorf("同步续签后服务端证书至配置目录失败（已自动回滚旧证书）：%w", err)
		}
		return res, fmt.Errorf("同步续签后服务端证书至配置目录失败：%w", err)
	}
	excludeBackupName := ""
	if backupPath != "" {
		excludeBackupName = filepath.Base(backupPath)
	}
	prunePKIRenewBackupsExcluding(paths.BackupDir(), maxPKIRenewBackups, excludeBackupName)

	newSummary := store.InspectPKI(pkiDir)
	if !srvKeyMatched {
		res.Detail = fmt.Sprintf(
			"检测到服务端证书与私钥不匹配，已自动轮换服务端私钥并重新签发至 %s（剩余 %d 天，CA 与已分发客户端免重装）",
			newSummary.ServerNotAfter,
			newSummary.ServerDaysLeft,
		)
	} else {
		res.Detail = fmt.Sprintf(
			"检测到服务端证书临近到期或已过期（原到期 %s），已自动轮换服务端私钥并续签至 %s（剩余 %d 天，CA 与已分发客户端免重装）",
			oldExpiryStr,
			newSummary.ServerNotAfter,
			newSummary.ServerDaysLeft,
		)
	}
	res.Renewed = true
	res.BackupDir = backupPath
	return res, nil
}

// PrunePKIRenewBackups keeps only the newest maxKeep pki-renew-* directories inside backupDir
// without traversing symlinks or reparse points.
func PrunePKIRenewBackups(backupDir string, maxKeep int) {
	prunePKIRenewBackupsExcluding(backupDir, maxKeep, "")
}

func prunePKIRenewBackupsExcluding(backupDir string, maxKeep int, excludeName string) {
	if strings.TrimSpace(backupDir) == "" || maxKeep < 0 {
		return
	}
	if err := CheckNotReparsePoint(backupDir); err != nil {
		return
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		return
	}
	type backupItem struct {
		name    string
		path    string
		modTime time.Time
	}
	var items []backupItem
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 || !entry.IsDir() {
			continue
		}
		if !strings.HasPrefix(entry.Name(), "pki-renew-") {
			continue
		}
		full := filepath.Join(backupDir, entry.Name())
		if rp, rerr := IsReparsePoint(full); rerr != nil || rp {
			continue
		}
		info, ierr := entry.Info()
		if ierr != nil {
			continue
		}
		items = append(items, backupItem{
			name:    entry.Name(),
			path:    full,
			modTime: info.ModTime(),
		})
	}
	if len(items) <= maxKeep {
		return
	}
	exclude := strings.TrimSpace(excludeName)
	sort.Slice(items, func(i, j int) bool {
		if exclude != "" {
			iEx := items[i].name == exclude
			jEx := items[j].name == exclude
			if iEx != jEx {
				return iEx
			}
		}
		if !items[i].modTime.Equal(items[j].modTime) {
			return items[i].modTime.After(items[j].modTime)
		}
		return items[i].name > items[j].name
	})
	for _, old := range items[maxKeep:] {
		if exclude != "" && old.name == exclude {
			continue
		}
		_ = removeSafeBackupDir(old.path)
	}
}

func removeSafeBackupDir(dir string) error {
	if rp, err := IsReparsePoint(dir); err != nil || rp {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		child := filepath.Join(dir, e.Name())
		if rp, rerr := IsReparsePoint(child); rerr != nil || rp {
			return errors.New("refusing to remove backup directory containing reparse point")
		}
		if e.IsDir() {
			if err := removeSafeBackupDir(child); err != nil {
				return err
			}
		} else {
			if err := os.Remove(child); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return os.Remove(dir)
}

package app

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/infra"
	"ovpn-manager/internal/version"
)

const (
	BackupManifestVersion          = 1
	BackupManifestFilename         = "manifest.json"
	MaxBackupZipBytes              = 16 << 20 // 16 MiB compressed archive limit
	MaxBackupEntryBytes            = 4 << 20  // 4 MiB single uncompressed file limit
	MaxBackupTotalUncompressedSize = 16 << 20 // 16 MiB total uncompressed budget (ZIP bomb guard)
	MaxBackupZipEntries            = 32       // strict entry count limit
)

var (
	backupPKIPaths = []string{
		"pki/ca.crt",
		"pki/ca.key",
		"pki/server.crt",
		"pki/server.key",
		"pki/ta.key",
	}
	backupAllowedPaths = []string{
		"pki/ca.crt",
		"pki/ca.key",
		"pki/server.crt",
		"pki/server.key",
		"pki/ta.key",
		"users.csv",
		"settings.json",
		"config/server.ovpn",
	}
	backupAllowedSet = func() map[string]struct{} {
		m := make(map[string]struct{}, len(backupAllowedPaths))
		for _, p := range backupAllowedPaths {
			m[p] = struct{}{}
		}
		return m
	}()
)

type BackupManifestEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type BackupManifest struct {
	Version    int                   `json:"version"`
	Product    string                `json:"product"`
	AppVersion string                `json:"app_version"`
	CreatedAt  string                `json:"created_at"`
	Files      []BackupManifestEntry `json:"files"`
}

// HasBackupableData reports whether the server currently holds PKI certificates or accounts that should be backed up before purge.
func (s *Services) HasBackupableData() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hasBackupableDataLocked()
}

func (s *Services) hasBackupableDataLocked() bool {
	if s.pkiStore.InspectPKI(s.paths.PKIDir()).Present {
		return true
	}
	for _, rel := range backupAllowedPaths {
		hostPath := s.resolveBackupHostPathLocked(rel)
		if strings.TrimSpace(hostPath) == "" {
			continue
		}
		if _, statErr := os.Lstat(hostPath); statErr == nil {
			if rel == "users.csv" {
				accts, err := s.accountRepo.ListAll()
				if err != nil || len(accts) > 0 {
					// Fail closed: corrupted or unreadable users.csv still requires backup before purge.
					return true
				}
				continue
			}
			// Any PKI file, settings.json, or config/server.ovpn present on disk is backupable data.
			return true
		} else if !errors.Is(statErr, fs.ErrNotExist) {
			// Fail closed on permission/sharing/reparse errors when probing any backupable file.
			return true
		}
	}
	return false
}

// ComputePurgeDataFingerprint computes a deterministic SHA-256 fingerprint over all backupable
// server files on disk under the cross-process PKI lock so purge tokens invalidate on any external mutation.
func (s *Services) ComputePurgeDataFingerprint() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.paths.DataDir != "" {
		if info, err := os.Lstat(s.paths.DataDir); err == nil && info.IsDir() {
			release, lerr := infra.AcquirePKILockWithACL(s.paths.DataDir, s.acl)
			if lerr != nil {
				return "", lerr
			}
			defer release()
		}
	}
	return s.computePurgeDataFingerprintLocked()
}

func (s *Services) computePurgeDataFingerprintLocked() (string, error) {
	h := sha256.New()
	for _, rel := range backupAllowedPaths {
		hostPath := s.resolveBackupHostPathLocked(rel)
		_, _ = io.WriteString(h, rel+"\x00")
		if strings.TrimSpace(hostPath) == "" {
			_, _ = io.WriteString(h, "EMPTY\n")
			continue
		}
		if err := infra.CheckNotReparsePoint(hostPath); err != nil {
			return "", err
		}
		raw, err := infra.ReadRegularFile(hostPath, MaxBackupEntryBytes)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				_, _ = io.WriteString(h, "MISSING\n")
				continue
			}
			return "", err
		}
		sum := sha256.Sum256(raw)
		_, _ = fmt.Fprintf(h, "FILE:%d:%x\n", len(raw), sum)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *Services) resolveBackupHostPathLocked(relPath string) string {
	switch relPath {
	case "pki/ca.crt", "pki/ca.key", "pki/server.crt", "pki/server.key", "pki/ta.key":
		return filepath.Join(s.paths.PKIDir(), strings.TrimPrefix(relPath, "pki/"))
	case "users.csv":
		return s.paths.UsersCSV()
	case "settings.json":
		return s.paths.SettingsFile()
	case "config/server.ovpn":
		return s.paths.ServerOVPN()
	default:
		return ""
	}
}

// ExportBackup packages existing whitelisted PKI, account, settings, and server config files
// into an in-memory ZIP archive with a SHA-256 verified manifest.json.
func (s *Services) ExportBackup() (ExportArtifact, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireAdminLocked(); err != nil {
		return ExportArtifact{}, err
	}
	if err := s.requireSafeDataDirLocked(); err != nil {
		return ExportArtifact{}, err
	}

	if s.paths.DataDir != "" {
		if info, err := os.Lstat(s.paths.DataDir); err == nil && info.IsDir() {
			releasePKILock, lerr := infra.AcquirePKILockWithACL(s.paths.DataDir, s.acl)
			if lerr != nil {
				return ExportArtifact{}, lerr
			}
			defer releasePKILock()
		}
	}

	type collectedFile struct {
		relPath string
		data    []byte
		entry   BackupManifestEntry
	}

	collected := make([]collectedFile, 0, len(backupAllowedPaths))
	rawPKIFiles := make(map[string][]byte, len(backupPKIPaths))
	var (
		rawUsersBytes []byte
		hasUsersFile  bool
		rawOVPNBytes  []byte
		hasOVPNFile   bool
	)
	fpHash := sha256.New()
	for _, rel := range backupAllowedPaths {
		hostPath := s.resolveBackupHostPathLocked(rel)
		_, _ = io.WriteString(fpHash, rel+"\x00")
		if strings.TrimSpace(hostPath) == "" {
			_, _ = io.WriteString(fpHash, "EMPTY\n")
			continue
		}
		if err := infra.CheckNotReparsePoint(hostPath); err != nil {
			return ExportArtifact{}, err
		}
		info, err := os.Lstat(hostPath)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				_, _ = io.WriteString(fpHash, "MISSING\n")
				continue
			}
			return ExportArtifact{}, &infra.EnvironmentError{
				Message: fmt.Sprintf("读取备份目标失败 %s：%v", hostPath, err),
				Cause:   err,
			}
		}
		if !info.Mode().IsRegular() {
			return ExportArtifact{}, &infra.EnvironmentError{
				Message: fmt.Sprintf("备份目标不是常规文件：%s", hostPath),
			}
		}
		raw, err := infra.ReadRegularFile(hostPath, MaxBackupEntryBytes)
		if err != nil {
			return ExportArtifact{}, err
		}
		rawSum := sha256.Sum256(raw)
		_, _ = fmt.Fprintf(fpHash, "FILE:%d:%x\n", len(raw), rawSum)

		if strings.HasPrefix(rel, "pki/") {
			rawPKIFiles[strings.TrimPrefix(rel, "pki/")] = raw
		}
		if rel == "users.csv" {
			rawUsersBytes = raw
			hasUsersFile = true
		}
		if rel == "config/server.ovpn" {
			rawOVPNBytes = raw
			hasOVPNFile = true
		}
		if rel == "settings.json" {
			raw, err = sanitizeExportedSettingsJSON(raw)
			if err != nil {
				return ExportArtifact{}, err
			}
		}
		sum := sha256.Sum256(raw)
		collected = append(collected, collectedFile{
			relPath: rel,
			data:    raw,
			entry: BackupManifestEntry{
				Path:   rel,
				Size:   int64(len(raw)),
				SHA256: hex.EncodeToString(sum[:]),
			},
		})
	}
	dataFingerprint := hex.EncodeToString(fpHash.Sum(nil))

	if len(collected) == 0 {
		return ExportArtifact{}, &domain.ValidationError{
			Field:   "backup",
			Message: "当前无可导出的证书、账号或配置数据。",
		}
	}
	// Never produce a backup archive with partial or cryptographically broken PKI, corrupted
	// users.csv, or invalid/dangerous server.ovpn that ImportBackup would reject.
	// Structurally valid but expired PKI IS allowed so disaster-recovery backup works even after certificate expiry.
	const cliPurgeHint = "如需先初始化证书再导出请先执行 PKI 初始化；若确认放弃当前不完整/损坏数据并彻底清空，请在管理员终端执行 enterprise-vpn-server uninstall --yes。"
	hasPKI := len(rawPKIFiles) > 0
	if hasPKI {
		if len(rawPKIFiles) != len(backupPKIPaths) {
			return ExportArtifact{}, &domain.ValidationError{
				Field:   "backup",
				Message: "当前 PKI 证书文件不完整（缺少 ca/server/ta.key 中的部分文件），无法导出可恢复的完整备份。" + cliPurgeHint,
			}
		}
		summary, structuralValid, _ := s.pkiStore.InspectPKIBytesStructural(rawPKIFiles)
		if !structuralValid {
			return ExportArtifact{}, &domain.ValidationError{
				Field:   "backup",
				Message: fmt.Sprintf("当前 PKI 证书结构校验失败，拒绝导出不可恢复的归档（%s）。%s", summary.Detail, cliPurgeHint),
			}
		}
	}
	var parsedAccounts []domain.Account
	if hasUsersFile {
		accts, perr := domain.ParseUsersCSV(bytes.NewReader(rawUsersBytes))
		if perr != nil {
			return ExportArtifact{}, &domain.ValidationError{
				Field:   "backup",
				Message: fmt.Sprintf("当前 users.csv 格式损坏，拒绝导出不可恢复的备份（%v）。%s", perr, cliPurgeHint),
			}
		}
		if verr := domain.ValidateAccountsForStore(accts); verr != nil {
			return ExportArtifact{}, &domain.ValidationError{
				Field:   "backup",
				Message: fmt.Sprintf("当前账号表校验失败，拒绝导出不可恢复的备份（%v）。%s", verr, cliPurgeHint),
			}
		}
		parsedAccounts = accts
	}
	var validatedNet domain.ServerNetworkConfig
	if hasOVPNFile {
		if derr := validateBackupServerOVPNDirectives(string(rawOVPNBytes)); derr != nil {
			return ExportArtifact{}, &domain.ValidationError{
				Field:   "backup",
				Message: fmt.Sprintf("当前 server.ovpn 包含危险或不受支持的指令，拒绝导出不可恢复的备份（%v）。%s", derr, cliPurgeHint),
			}
		}
		p, perr := domain.ParseServerConfig(string(rawOVPNBytes))
		if perr != nil {
			return ExportArtifact{}, &domain.ValidationError{
				Field:   "backup",
				Message: fmt.Sprintf("当前 server.ovpn 解析失败，拒绝导出不可恢复的备份（%v）。%s", perr, cliPurgeHint),
			}
		}
		vn, verr := domain.ValidateServerNetworkConfig(p.Network)
		if verr != nil {
			return ExportArtifact{}, &domain.ValidationError{
				Field:   "backup",
				Message: fmt.Sprintf("当前 server.ovpn 网络参数无效，拒绝导出不可恢复的备份（%v）。%s", verr, cliPurgeHint),
			}
		}
		validatedNet = vn
	}
	// Always validate cross-artifact importability (including config-only without PKI or
	// users-only against current subnet) so ExportBackup never produces an archive ImportBackup rejects.
	if hasOVPNFile || hasUsersFile {
		if _, perr := s.planBackupImportLocked(hasPKI, hasUsersFile, hasOVPNFile, parsedAccounts, validatedNet); perr != nil {
			return ExportArtifact{}, &domain.ValidationError{
				Field:   "backup",
				Message: fmt.Sprintf("当前备份跨文件一致性校验失败，拒绝导出不可恢复的备份（%v）。%s", perr, cliPurgeHint),
			}
		}
	}

	now := s.nowFn()
	manifest := BackupManifest{
		Version:    BackupManifestVersion,
		Product:    version.ServerProductName,
		AppVersion: version.Version,
		CreatedAt:  now.UTC().Format(time.RFC3339),
		Files:      make([]BackupManifestEntry, 0, len(collected)),
	}
	for _, cf := range collected {
		manifest.Files = append(manifest.Files, cf.entry)
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return ExportArtifact{}, fmt.Errorf("编码备份清单失败：%w", err)
	}
	manifestBytes = append(manifestBytes, '\n')

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	writeEntry := func(name string, data []byte) error {
		fh := &zip.FileHeader{
			Name:     name,
			Method:   zip.Deflate,
			Modified: now.UTC(),
		}
		fh.SetMode(0o600)
		w, err := zw.CreateHeader(fh)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}

	if err := writeEntry(BackupManifestFilename, manifestBytes); err != nil {
		_ = zw.Close()
		return ExportArtifact{}, fmt.Errorf("写入备份清单失败：%w", err)
	}
	for _, cf := range collected {
		if err := writeEntry(cf.relPath, cf.data); err != nil {
			_ = zw.Close()
			return ExportArtifact{}, fmt.Errorf("写入备份条目 %s 失败：%w", cf.relPath, err)
		}
	}
	if err := zw.Close(); err != nil {
		return ExportArtifact{}, fmt.Errorf("封装 ZIP 备份归档失败：%w", err)
	}

	var randBuf [2]byte
	_, _ = rand.Read(randBuf[:])
	filename := fmt.Sprintf("enterprise-vpn-backup-%s-%s.zip", now.In(time.Local).Format("20060102-150405"), hex.EncodeToString(randBuf[:]))
	art := makeArtifact(filename, "application/zip", buf.Bytes())
	art.DataFingerprint = dataFingerprint
	return art, nil
}

func validateBackupEntryName(name string) error {
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\\") {
		return &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份归档包含非法路径：%q", name)}
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份归档包含非法路径跳转：%q", name)}
		}
	}
	if path.Clean(name) != name {
		return &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份归档包含非规范路径：%q", name)}
	}
	if name == BackupManifestFilename {
		return nil
	}
	if _, ok := backupAllowedSet[name]; !ok {
		return &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份归档包含未授权的文件路径：%s", name)}
	}
	return nil
}

func parseBackupZipArchive(zipBytes []byte) (BackupManifest, map[string][]byte, error) {
	if len(zipBytes) == 0 {
		return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: "备份文件为空。"}
	}
	if len(zipBytes) > MaxBackupZipBytes {
		return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: "备份文件大小超过 16 MiB 上限。"}
	}

	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("无效的 ZIP 备份归档：%v", err)}
	}
	if len(zr.File) > MaxBackupZipEntries {
		return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份归档条目数量超过上限（最多 %d 项）。", MaxBackupZipEntries)}
	}

	files := make(map[string][]byte, len(zr.File))
	totalUncompressed := 0
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/") {
			return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份归档不支持目录条目：%s", f.Name)}
		}
		if f.Mode()&os.ModeSymlink != 0 || !f.Mode().IsRegular() {
			return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份归档包含符号链接或非常规文件：%s", f.Name)}
		}
		if err := validateBackupEntryName(f.Name); err != nil {
			return BackupManifest{}, nil, err
		}
		if _, dup := files[f.Name]; dup {
			return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份归档包含重复条目：%s", f.Name)}
		}
		if f.UncompressedSize64 > MaxBackupEntryBytes {
			return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份条目 %s 超过 4 MiB 单文件上限。", f.Name)}
		}
		if uint64(totalUncompressed)+f.UncompressedSize64 > MaxBackupTotalUncompressedSize {
			return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: "备份归档累计解压大小超过 16 MiB 安全上限。"}
		}

		rc, err := f.Open()
		if err != nil {
			return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("读取备份条目 %s 失败：%v", f.Name, err)}
		}
		raw, readErr := io.ReadAll(io.LimitReader(rc, MaxBackupEntryBytes+1))
		closeErr := rc.Close()
		if readErr != nil {
			return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("解压备份条目 %s 失败：%v", f.Name, readErr)}
		}
		if closeErr != nil {
			return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("关闭备份条目 %s 失败：%v", f.Name, closeErr)}
		}
		if len(raw) > MaxBackupEntryBytes {
			return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份条目 %s 解压后超过 4 MiB 上限。", f.Name)}
		}
		totalUncompressed += len(raw)
		if totalUncompressed > MaxBackupTotalUncompressedSize {
			return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: "备份归档累计解压大小超过 16 MiB 安全上限。"}
		}
		files[f.Name] = raw
	}

	manifestRaw, ok := files[BackupManifestFilename]
	if !ok {
		return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: "备份归档缺少 manifest.json 清单文件。"}
	}

	var manifest BackupManifest
	dec := json.NewDecoder(bytes.NewReader(manifestRaw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("manifest.json 格式无效：%v", err)}
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: "manifest.json 包含多余内容。"}
	}
	if manifest.Version != BackupManifestVersion {
		return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("不支持的备份清单版本：%d（仅支持版本 %d）。", manifest.Version, BackupManifestVersion)}
	}
	if len(manifest.Files) == 0 {
		return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: "manifest.json 文件清单为空。"}
	}

	listed := make(map[string]struct{}, len(manifest.Files))
	for _, entry := range manifest.Files {
		if entry.Path == BackupManifestFilename {
			return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: "manifest.json 清单不得包含 manifest.json 自身。"}
		}
		if err := validateBackupEntryName(entry.Path); err != nil {
			return BackupManifest{}, nil, err
		}
		if _, dup := listed[entry.Path]; dup {
			return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("manifest.json 包含重复文件路径：%s", entry.Path)}
		}
		listed[entry.Path] = struct{}{}

		raw, exists := files[entry.Path]
		if !exists {
			return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份归档缺少清单声明的文件：%s", entry.Path)}
		}
		if int64(len(raw)) != entry.Size {
			return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份文件 %s 大小校验不匹配（清单=%d，实际=%d）。", entry.Path, entry.Size, len(raw))}
		}
		sum := sha256.Sum256(raw)
		gotSHA := hex.EncodeToString(sum[:])
		wantSHA := strings.ToLower(strings.TrimSpace(entry.SHA256))
		if len(wantSHA) != 64 || gotSHA != wantSHA {
			return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份文件 %s SHA-256 校验失败，文件可能已损坏或被篡改。", entry.Path)}
		}
	}

	for name := range files {
		if name == BackupManifestFilename {
			continue
		}
		if _, ok := listed[name]; !ok {
			return BackupManifest{}, nil, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份归档包含清单未登记的多余文件：%s", name)}
		}
	}

	delete(files, BackupManifestFilename)
	return manifest, files, nil
}

func validateBackupSettingsJSON(raw []byte) (infra.ServerSettings, error) {
	cleaned := bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	if len(bytes.TrimSpace(cleaned)) == 0 {
		return infra.ServerSettings{}, &domain.ValidationError{Field: "backup", Message: "备份中的 settings.json 内容为空。"}
	}
	var st infra.ServerSettings
	if err := json.Unmarshal(cleaned, &st); err != nil {
		return infra.ServerSettings{}, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份中的 settings.json 格式无效：%v", err)}
	}
	// Never adopt host-specific OpenVPNDir from portable backup archives.
	st.OpenVPNDir = ""
	st.PublicHost = strings.TrimSpace(st.PublicHost)
	if st.PublicHost != "" {
		validHost, err := domain.ValidatePublicHost(st.PublicHost)
		if err != nil {
			return infra.ServerSettings{}, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份中的 settings.json 公网地址无效：%v", err)}
		}
		st.PublicHost = validHost
	}
	if strings.TrimSpace(st.ProfileName) == "" {
		st.ProfileName = version.DefaultProfileName
	} else {
		validName, err := domain.ValidateProfileName(st.ProfileName)
		if err != nil {
			return infra.ServerSettings{}, &domain.ValidationError{Field: "backup", Message: fmt.Sprintf("备份中的 settings.json 配置标识名无效：%v", err)}
		}
		st.ProfileName = validName
	}
	return st, nil
}

func sanitizeExportedSettingsJSON(raw []byte) ([]byte, error) {
	var st infra.ServerSettings
	if err := json.Unmarshal(raw, &st); err != nil {
		// Corrupted settings.json must never block disaster-recovery export of PKI and accounts.
		st = infra.DefaultServerSettings()
	}
	st.PublicHost = strings.TrimSpace(st.PublicHost)
	if st.PublicHost != "" {
		if validHost, err := domain.ValidatePublicHost(st.PublicHost); err == nil {
			st.PublicHost = validHost
		} else {
			st.PublicHost = ""
		}
	}
	st.ProfileName = strings.TrimSpace(st.ProfileName)
	if st.ProfileName != "" {
		if validName, err := domain.ValidateProfileName(st.ProfileName); err == nil {
			st.ProfileName = validName
		} else {
			st.ProfileName = version.DefaultProfileName
		}
	}
	st.OpenVPNDir = ""
	encoded, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("编码便携分发设置失败：%w", err)
	}
	return append(encoded, '\n'), nil
}

func validateBackupServerOVPNDirectives(text string) error {
	if err := domain.ValidateServerOVPNDirectives(text); err != nil {
		return &domain.ValidationError{Field: "backup", Message: err.Error()}
	}
	authExe, _, hasAuth, err := domain.ExtractServerOVPNAuthVerify(text)
	if err != nil {
		return &domain.ValidationError{Field: "backup", Message: err.Error()}
	}
	if hasAuth {
		// Backup archives from any OS must reference the managed server binary name.
		norm := strings.ReplaceAll(strings.TrimSpace(authExe), "\\", "/")
		base := norm
		if idx := strings.LastIndexByte(norm, '/'); idx >= 0 {
			base = norm[idx+1:]
		}
		baseNoExt := strings.TrimSuffix(strings.ToLower(base), ".exe")
		if baseNoExt != strings.ToLower(version.ServerBinaryName) {
			return &domain.ValidationError{
				Field:   "backup",
				Message: fmt.Sprintf("server.ovpn auth-user-pass-verify 程序名不受信任：%s（仅允许 %s）。", base, version.ServerBinaryName),
			}
		}
	}
	return nil
}

type backupRollbackState struct {
	dataDirExisted   bool
	wasRunning       bool
	stagedServiceExe string
	prevSettings     infra.ServerSettings
	prevPaths        infra.RuntimePaths
	pkiFiles         map[string]fileSnap
	usersCSV         fileSnap
	settingsFile     fileSnap
	mgmtPW           fileSnap
	serverOVPN       fileSnap
	deployedPKI      map[string]fileSnap
	ccdExisted       bool
	ccdFiles         map[string][]byte
}

func (s *Services) captureBackupRollbackLocked(wasRunning bool) (backupRollbackState, error) {
	dataDirExisted := false
	if s.paths.DataDir != "" {
		if _, err := os.Lstat(s.paths.DataDir); err == nil {
			dataDirExisted = true
		} else if !errors.Is(err, fs.ErrNotExist) {
			return backupRollbackState{}, fmt.Errorf("检查数据目录状态失败：%w", err)
		}
	}
	usersSnap, err := captureFileSnap(s.paths.UsersCSV())
	if err != nil {
		return backupRollbackState{}, err
	}
	settingsSnap, err := captureFileSnap(s.paths.SettingsFile())
	if err != nil {
		return backupRollbackState{}, err
	}
	mgmtSnap, err := captureFileSnap(s.paths.MgmtPWFile())
	if err != nil {
		return backupRollbackState{}, err
	}
	ovpnSnap, err := captureFileSnap(s.paths.ServerOVPN())
	if err != nil {
		return backupRollbackState{}, err
	}
	snap := backupRollbackState{
		dataDirExisted: dataDirExisted,
		wasRunning:     wasRunning,
		prevSettings:   s.settings,
		prevPaths:      s.paths,
		pkiFiles:       make(map[string]fileSnap, len(backupPKIPaths)),
		usersCSV:       usersSnap,
		settingsFile:   settingsSnap,
		mgmtPW:         mgmtSnap,
		serverOVPN:     ovpnSnap,
		deployedPKI:    make(map[string]fileSnap, 4),
		ccdFiles:       make(map[string][]byte),
	}
	for _, rel := range backupPKIPaths {
		name := strings.TrimPrefix(rel, "pki/")
		fsSnap, serr := captureFileSnap(filepath.Join(s.paths.PKIDir(), name))
		if serr != nil {
			return backupRollbackState{}, serr
		}
		snap.pkiFiles[name] = fsSnap
	}
	if s.paths.ConfigDir != "" {
		for _, name := range []string{"ca.crt", "server.crt", "server.key", "ta.key"} {
			fsSnap, serr := captureFileSnap(filepath.Join(s.paths.ConfigDir, name))
			if serr != nil {
				return backupRollbackState{}, serr
			}
			snap.deployedPKI[name] = fsSnap
		}
	}
	ccdExisted, ccdFiles, err := captureCCDFiles(s.paths.CCDDir())
	if err != nil {
		return backupRollbackState{}, err
	}
	snap.ccdExisted = ccdExisted
	snap.ccdFiles = ccdFiles
	return snap, nil
}

func (s *Services) rollbackBackupLocked(snap backupRollbackState, beforeRestart func()) string {
	var errs []string

	for name, fsSnap := range snap.pkiFiles {
		if err := restoreFileSnap(filepath.Join(snap.prevPaths.PKIDir(), name), fsSnap, s.acl.LockPrivateFile); err != nil {
			errs = append(errs, fmt.Sprintf("pki/%s(%v)", name, err))
		}
	}
	if err := restoreFileSnap(snap.prevPaths.UsersCSV(), snap.usersCSV, s.acl.GrantServiceRead); err != nil {
		errs = append(errs, fmt.Sprintf("users.csv(%v)", err))
	}
	if err := restoreFileSnap(snap.prevPaths.SettingsFile(), snap.settingsFile, s.acl.LockPrivateFile); err != nil {
		errs = append(errs, fmt.Sprintf("settings.json(%v)", err))
	}
	if err := restoreFileSnap(snap.prevPaths.MgmtPWFile(), snap.mgmtPW, s.acl.GrantServiceRead); err != nil {
		errs = append(errs, fmt.Sprintf("management.pw(%v)", err))
	}
	if snap.prevPaths.ConfigDir != "" {
		for _, name := range []string{"ca.crt", "server.crt", "server.key", "ta.key"} {
			if err := restoreFileSnap(filepath.Join(snap.prevPaths.ConfigDir, name), snap.deployedPKI[name], s.acl.GrantServiceRead); err != nil {
				errs = append(errs, fmt.Sprintf("config/%s(%v)", name, err))
			}
		}
	}
	if ccdDir := snap.prevPaths.CCDDir(); ccdDir != "" {
		if !snap.ccdExisted {
			_ = os.RemoveAll(ccdDir)
		} else {
			if entries, err := os.ReadDir(ccdDir); err == nil {
				for _, e := range entries {
					if e.Type().IsRegular() {
						if _, keep := snap.ccdFiles[e.Name()]; !keep {
							_ = os.Remove(filepath.Join(ccdDir, e.Name()))
						}
					}
				}
			}
			for name, raw := range snap.ccdFiles {
				if err := infra.AtomicWriteBytes(filepath.Join(ccdDir, name), raw, 0o600, s.acl.GrantServiceRead); err != nil {
					errs = append(errs, fmt.Sprintf("ccd/%s(%v)", name, err))
				}
			}
		}
	}
	if err := restoreFileSnap(snap.prevPaths.ServerOVPN(), snap.serverOVPN, s.acl.GrantServiceRead); err != nil {
		errs = append(errs, fmt.Sprintf("server.ovpn(%v)", err))
	}

	s.settings = snap.prevSettings
	s.paths = snap.prevPaths
	s.refreshServiceCtlLocked()

	if beforeRestart != nil {
		beforeRestart()
	}

	if !snap.dataDirExisted {
		s.pruneEmptyFreshDataDirsLocked()
	}
	if snap.stagedServiceExe != "" {
		_ = infra.RemoveOrRetireBinary(snap.stagedServiceExe)
		binDir := filepath.Dir(snap.stagedServiceExe)
		_, _ = infra.RemoveDirIfEmpty(binDir)
		if parent := filepath.Dir(binDir); infra.IsManagedBrandParentDir(parent) {
			_, _ = infra.RemoveDirIfEmpty(parent)
		}
	}

	restarted := false
	if snap.wasRunning && snap.serverOVPN.exists {
		st, _ := s.serviceCtl.QueryState()
		if st != domain.ServiceRunning {
			if err := s.serviceCtl.Start(defaultServiceStartTimeout); err != nil {
				errs = append(errs, fmt.Sprintf("恢复启动原服务失败(%v)", err))
			} else {
				restarted = true
			}
		}
	}

	if len(errs) > 0 {
		return "备份导入自动回滚部分失败：" + strings.Join(errs, "；")
	}
	if restarted {
		return "已自动回滚至导入前全部证书、账号与配置并恢复原服务运行"
	}
	return "已自动回滚至导入前状态"
}

type backupImportPlan struct {
	effectiveAccounts []domain.Account
	effectiveSubnet   string
	renderedOVPN      []byte
	shouldWriteOVPN   bool
	diskOVPNExists    bool
}

func (s *Services) planBackupImportLocked(
	hasPKI, hasUsers, hasOVPN bool,
	parsedAccounts []domain.Account,
	validatedNet domain.ServerNetworkConfig,
) (backupImportPlan, error) {
	if hasOVPN && !hasPKI {
		certSummary := s.pkiStore.InspectPKI(s.paths.PKIDir())
		if !certSummary.Present || !certSummary.Valid {
			return backupImportPlan{}, &domain.ValidationError{
				Field:   "backup",
				Message: fmt.Sprintf("备份包含 server.ovpn 但未包含 PKI 证书，且本机缺少有效的 PKI 证书（%s），请先初始化 PKI 或导入包含完整 PKI 的备份。", certSummary.Detail),
			}
		}
	}

	var (
		effectiveNet    domain.ServerNetworkConfig
		hasEffectiveNet bool
		diskOVPNExists  bool
	)
	if hasOVPN {
		effectiveNet = validatedNet
		hasEffectiveNet = true
	} else if ovpnPath := s.paths.ServerOVPN(); ovpnPath != "" {
		if _, statErr := os.Lstat(ovpnPath); statErr == nil {
			diskOVPNExists = true
			parsedDisk, perr := s.readAppliedServerConfigLocked()
			if perr != nil {
				return backupImportPlan{}, &domain.ValidationError{
					Field:   "backup",
					Message: fmt.Sprintf("本机现有 server.ovpn 无效，无法与部分备份合并校验：%v", perr),
				}
			}
			effectiveNet = parsedDisk.Network
			hasEffectiveNet = true
		} else if !errors.Is(statErr, fs.ErrNotExist) {
			return backupImportPlan{}, &infra.EnvironmentError{
				Message: fmt.Sprintf("检查本机 server.ovpn 失败：%v", statErr),
				Cause:   statErr,
			}
		}
	}

	effectiveAccounts := parsedAccounts
	if !hasUsers {
		existingAccts, lerr := s.accountRepo.ListAll()
		if lerr != nil {
			return backupImportPlan{}, lerr
		}
		effectiveAccounts = existingAccts
	}

	effectiveSubnet := version.DefaultVPNNetwork
	var effectivePushRoutes []string
	if hasEffectiveNet {
		effectiveSubnet = effectiveNet.VPNNetwork
		effectivePushRoutes = effectiveNet.PushRoutes
	}

	for _, acct := range effectiveAccounts {
		if _, err := domain.ValidateFixedIP(acct.FixedIP, acct.Username, effectiveSubnet, effectiveAccounts); err != nil {
			return backupImportPlan{}, &domain.ValidationError{
				Field:   "backup",
				Message: fmt.Sprintf("账号 %s 的固定 IP 与目标网络配置冲突：%v", acct.Username, err),
			}
		}
		if _, err := domain.ValidateIRoutes(acct.IRoutes, acct.Username, effectiveSubnet, effectivePushRoutes, effectiveAccounts); err != nil {
			return backupImportPlan{}, &domain.ValidationError{
				Field:   "backup",
				Message: fmt.Sprintf("账号 %s 的节点子网 iroute 与目标网络配置冲突：%v", acct.Username, err),
			}
		}
	}

	effectiveIRoutes := domain.CollectActiveClientIRoutes(effectiveAccounts, s.nowFn())
	shouldWriteOVPN := hasOVPN || (hasUsers && diskOVPNExists)
	var renderedOVPN []byte
	if shouldWriteOVPN {
		renderPaths := s.paths
		if strings.TrimSpace(renderPaths.ServiceExe) == "" && strings.TrimSpace(renderPaths.AuthExeOverride) == "" {
			if selfExe, serr := s.resolveSelfExePathLocked(); serr == nil {
				renderPaths.AuthExeOverride = selfExe
			}
		}
		ovpnText, berr := domain.BuildServerConfig(
			renderPaths.ToDomainServerPaths(),
			effectiveNet,
			s.mgmtPort,
			effectiveIRoutes,
		)
		if berr != nil {
			return backupImportPlan{}, berr
		}
		renderedOVPN = []byte(ovpnText)
	}

	return backupImportPlan{
		effectiveAccounts: effectiveAccounts,
		effectiveSubnet:   effectiveSubnet,
		renderedOVPN:      renderedOVPN,
		shouldWriteOVPN:   shouldWriteOVPN,
		diskOVPNExists:    diskOVPNExists,
	}, nil
}

// ImportBackup verifies and atomically restores a backup ZIP archive with full rollback on any error.
func (s *Services) ImportBackup(zipBytes []byte) (MutationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireAdminLocked(); err != nil {
		return MutationResult{}, err
	}
	if err := s.requireSafeDataDirLocked(); err != nil {
		return MutationResult{}, err
	}

	_, files, err := parseBackupZipArchive(zipBytes)
	if err != nil {
		return MutationResult{}, err
	}

	// Semantic validation of every included artifact BEFORE mutating any disk state.
	pkiCount := 0
	for _, rel := range backupPKIPaths {
		if _, ok := files[rel]; ok {
			pkiCount++
		}
	}
	hasPKI := pkiCount > 0
	if hasPKI && pkiCount != len(backupPKIPaths) {
		return MutationResult{}, &domain.ValidationError{
			Field:   "backup",
			Message: "备份中的 PKI 证书文件不完整（必须同时包含 ca.crt、ca.key、server.crt、server.key 与 ta.key）。",
		}
	}
	pkiExpiredWarning := ""
	if hasPKI {
		pkiFiles := make(map[string][]byte, len(backupPKIPaths))
		for _, rel := range backupPKIPaths {
			pkiFiles[strings.TrimPrefix(rel, "pki/")] = files[rel]
		}
		summary, structuralValid, pkiExpired := s.pkiStore.InspectPKIBytesStructural(pkiFiles)
		if !summary.Present || !structuralValid {
			return MutationResult{}, &domain.ValidationError{
				Field:   "backup",
				Message: fmt.Sprintf("备份中的 PKI 证书校验失败：%s", summary.Detail),
			}
		}
		if pkiExpired {
			pkiExpiredWarning = "备份中恢复的 PKI 证书已过期，请在恢复完成后尽快执行证书续签或重建 PKI。"
		}
	}

	var (
		hasUsers       bool
		parsedAccounts []domain.Account
	)
	if rawUsers, ok := files["users.csv"]; ok {
		hasUsers = true
		accts, perr := domain.ParseUsersCSV(bytes.NewReader(rawUsers))
		if perr != nil {
			return MutationResult{}, &domain.ValidationError{
				Field:   "backup",
				Message: fmt.Sprintf("备份中的 users.csv 无效：%v", perr),
			}
		}
		if verr := domain.ValidateAccountsForStore(accts); verr != nil {
			return MutationResult{}, &domain.ValidationError{
				Field:   "backup",
				Message: fmt.Sprintf("备份中的账号数据校验失败：%v", verr),
			}
		}
		parsedAccounts = accts
	}

	var (
		hasSettings    bool
		parsedSettings infra.ServerSettings
	)
	if rawSettings, ok := files["settings.json"]; ok {
		hasSettings = true
		st, serr := validateBackupSettingsJSON(rawSettings)
		if serr != nil {
			return MutationResult{}, serr
		}
		parsedSettings = st
	}

	var (
		hasOVPN      bool
		validatedNet domain.ServerNetworkConfig
	)
	if rawOVPN, ok := files["config/server.ovpn"]; ok {
		hasOVPN = true
		if derr := validateBackupServerOVPNDirectives(string(rawOVPN)); derr != nil {
			return MutationResult{}, derr
		}
		p, perr := domain.ParseServerConfig(string(rawOVPN))
		if perr != nil {
			return MutationResult{}, &domain.ValidationError{
				Field:   "backup",
				Message: fmt.Sprintf("备份中的 server.ovpn 无效：%v", perr),
			}
		}
		vn, verr := domain.ValidateServerNetworkConfig(p.Network)
		if verr != nil {
			return MutationResult{}, &domain.ValidationError{
				Field:   "backup",
				Message: fmt.Sprintf("备份中的 server.ovpn 网络参数无效：%v", verr),
			}
		}
		validatedNet = vn
	}

	// Pre-validate cross-artifact invariants (PKI, FixedIP, IRoutes, canonical server.ovpn) BEFORE mutating disk.
	plan, err := s.planBackupImportLocked(hasPKI, hasUsers, hasOVPN, parsedAccounts, validatedNet)
	if err != nil {
		return MutationResult{}, err
	}

	dataDirExistedBefore := false
	if s.paths.DataDir != "" {
		if _, statErr := os.Lstat(s.paths.DataDir); statErr == nil {
			dataDirExistedBefore = true
		}
	}

	// Stop any running or START_PENDING service BEFORE acquiring .pki.lock so a starting
	// daemon performing AutoRenewServerCertWithPolicy never deadlocks with ImportBackup.
	var logs []string
	svcStateBefore, _ := s.serviceCtl.QueryState()
	wasRunning := svcStateBefore == domain.ServiceRunning || svcStateBefore == domain.ServiceStartPending
	if wasRunning {
		s.invalidateSessionsCacheLocked()
		if err := s.serviceCtl.Stop(30 * time.Second); err != nil {
			return MutationResult{}, fmt.Errorf("导入备份前停止运行中服务失败：%w", err)
		}
		logs = append(logs, "已停止运行中的 OpenVPN 服务以执行原子恢复")
	}

	restartStoppedServiceIfNeeded := func() {
		if wasRunning {
			_ = s.serviceCtl.Start(defaultServiceStartTimeout)
		}
	}

	if err := s.ensureDataDirLocked(); err != nil {
		if !dataDirExistedBefore {
			s.pruneEmptyFreshDataDirsLocked()
		}
		restartStoppedServiceIfNeeded()
		return MutationResult{Logs: logs}, err
	}
	releasePKILock, err := infra.AcquirePKILockWithACL(s.paths.DataDir, s.acl)
	if err != nil {
		if !dataDirExistedBefore {
			s.pruneEmptyFreshDataDirsLocked()
		}
		restartStoppedServiceIfNeeded()
		return MutationResult{Logs: logs}, err
	}
	pkiLockHeld := true
	releasePKINow := func() {
		if pkiLockHeld {
			pkiLockHeld = false
			releasePKILock()
		}
	}
	defer releasePKINow()

	// Re-validate merged disk state and capture rollback snapshot under the cross-process lock.
	if dataDirExistedBefore {
		plan, err = s.planBackupImportLocked(hasPKI, hasUsers, hasOVPN, parsedAccounts, validatedNet)
		if err != nil {
			releasePKINow()
			restartStoppedServiceIfNeeded()
			return MutationResult{Logs: logs}, err
		}
	}
	snap, snapErr := s.captureBackupRollbackLocked(wasRunning)
	if snapErr != nil {
		releasePKINow()
		restartStoppedServiceIfNeeded()
		return MutationResult{Logs: logs}, snapErr
	}
	snap.dataDirExisted = dataDirExistedBefore

	failAndRollback := func(cause error, reacquireLock bool) (MutationResult, error) {
		if reacquireLock && !pkiLockHeld && s.paths.DataDir != "" {
			if rel, lerr := infra.AcquirePKILockWithACL(s.paths.DataDir, s.acl); lerr == nil {
				releasePKILock = rel
				pkiLockHeld = true
			}
		}
		rbMsg := s.rollbackBackupLocked(snap, releasePKINow)
		logs = append(logs, rbMsg)
		return MutationResult{Logs: logs}, fmt.Errorf("%w（%s）", cause, rbMsg)
	}

	if hasPKI {
		if _, err := infra.EnsureManagedServerDir(s.paths.PKIDir()); err != nil {
			return failAndRollback(err, false)
		}
		if err := s.acl.LockPrivateDir(s.paths.PKIDir()); err != nil {
			return failAndRollback(err, false)
		}
		for _, rel := range backupPKIPaths {
			name := strings.TrimPrefix(rel, "pki/")
			dst := filepath.Join(s.paths.PKIDir(), name)
			if err := infra.AtomicWriteBytes(dst, files[rel], 0o600, s.acl.LockPrivateFile); err != nil {
				return failAndRollback(fmt.Errorf("恢复 pki/%s 失败：%w", name, err), false)
			}
		}
		logs = append(logs, "已恢复 PKI 根证书、服务端证书、私钥与 ta.key")
	}

	if hasUsers {
		if err := infra.AtomicWriteBytes(s.paths.UsersCSV(), files["users.csv"], 0o600, s.acl.GrantServiceRead); err != nil {
			return failAndRollback(fmt.Errorf("恢复 users.csv 失败：%w", err), false)
		}
		logs = append(logs, fmt.Sprintf("已恢复账号表 users.csv（共 %d 个账号）", len(parsedAccounts)))
	}

	if hasSettings {
		restoredSettings := parsedSettings
		// Always preserve the local host's OpenVPN runtime path; never adopt openvpn_dir from backups.
		restoredSettings.OpenVPNDir = s.settings.OpenVPNDir
		if err := s.settingsRepo.Save(restoredSettings); err != nil {
			return failAndRollback(fmt.Errorf("恢复 settings.json 失败：%w", err), false)
		}
		s.settings = restoredSettings
		logs = append(logs, "已恢复分发设置 settings.json")
	}

	if hasOVPN {
		if s.paths.ConfigDir == "" {
			return failAndRollback(&infra.EnvironmentError{Message: "配置目录未就绪，无法恢复 server.ovpn。"}, false)
		}
		if err := infra.CheckNotReparsePoint(s.paths.ConfigDir); err != nil {
			return failAndRollback(err, false)
		}
		if _, err := infra.EnsureManagedServerDir(s.paths.ConfigDir); err != nil {
			return failAndRollback(err, false)
		}
		if err := s.acl.GrantServiceDirTraverse(s.paths.ConfigDir); err != nil {
			return failAndRollback(err, false)
		}
		if err := infra.AtomicWriteBytes(s.paths.ServerOVPN(), plan.renderedOVPN, 0o600, s.acl.GrantServiceRead); err != nil {
			return failAndRollback(fmt.Errorf("恢复 server.ovpn 失败：%w", err), false)
		}
		if s.paths.TmpDir() != "" {
			if _, err := infra.EnsureManagedServerDir(s.paths.TmpDir()); err != nil {
				return failAndRollback(err, false)
			}
			if err := s.acl.GrantServiceRWDir(s.paths.TmpDir()); err != nil {
				return failAndRollback(err, false)
			}
		}
		if s.paths.LogDir != "" {
			if _, err := infra.EnsureManagedServerDir(s.paths.LogDir); err != nil {
				return failAndRollback(err, false)
			}
			if err := s.acl.EnsureLogDirAccess(s.paths.LogDir); err != nil {
				return failAndRollback(err, false)
			}
			if err := ensureLogFileWithACL(s.paths.ServerLog(), s.acl); err != nil {
				return failAndRollback(err, false)
			}
			if err := ensureLogFileWithACL(s.paths.StatusLog(), s.acl); err != nil {
				return failAndRollback(err, false)
			}
		}
		if mgmtPath := s.paths.MgmtPWFile(); mgmtPath != "" {
			if _, statErr := os.Lstat(mgmtPath); errors.Is(statErr, fs.ErrNotExist) {
				pw, gerr := generateManagementPassword()
				if gerr != nil {
					return failAndRollback(gerr, false)
				}
				if werr := infra.AtomicWriteText(mgmtPath, pw+"\n", 0o600, s.acl.GrantServiceRead); werr != nil {
					return failAndRollback(werr, false)
				}
			}
		}
		logs = append(logs, "已恢复服务端网络配置 server.ovpn")
	} else if plan.shouldWriteOVPN {
		if err := infra.CheckNotReparsePoint(s.paths.ConfigDir); err != nil {
			return failAndRollback(err, false)
		}
		if err := infra.AtomicWriteBytes(s.paths.ServerOVPN(), plan.renderedOVPN, 0o600, s.acl.GrantServiceRead); err != nil {
			return failAndRollback(fmt.Errorf("同步更新 server.ovpn 失败：%w", err), false)
		}
		logs = append(logs, "已同步更新 server.ovpn 中的节点子网回程路由")
	}

	if plan.shouldWriteOVPN && !s.allowUserProfile && !s.offline && strings.TrimSpace(s.paths.ServiceExe) != "" {
		if selfExe, serr := s.resolveSelfExePathLocked(); serr == nil && strings.TrimSpace(selfExe) != "" {
			_, svcExistedBefore := os.Lstat(s.paths.ServiceExe)
			if stagedSvc, syncErr := infra.SyncServerServiceExe(selfExe, s.paths, s.acl); syncErr != nil {
				return failAndRollback(fmt.Errorf("同步系统服务与认证宿主二进制失败：%w", syncErr), false)
			} else if stagedSvc != "" {
				if svcExistedBefore != nil {
					snap.stagedServiceExe = stagedSvc
				}
				logs = append(logs, "已同步系统服务与认证宿主二进制："+stagedSvc)
			}
		}
	}

	serverOVPNExists := false
	if ovpnPath := s.paths.ServerOVPN(); ovpnPath != "" {
		if _, statErr := os.Stat(ovpnPath); statErr == nil {
			serverOVPNExists = true
		}
	}

	if serverOVPNExists {
		if s.pkiStore.InspectPKI(s.paths.PKIDir()).Valid {
			if err := s.pkiStore.SyncPKIToConfigDir(s.paths.PKIDir(), s.paths.ConfigDir); err != nil {
				return failAndRollback(err, false)
			}
			logs = append(logs, "已同步 PKI 证书与密钥至配置目录")
		}
		if _, err := infra.EnsureManagedServerDir(s.paths.CCDDir()); err != nil {
			return failAndRollback(err, false)
		}
		if err := s.acl.GrantServiceDirTraverse(s.paths.CCDDir()); err != nil {
			return failAndRollback(err, false)
		}
		if err := s.accountRepo.ReconcileCCD(plan.effectiveAccounts, plan.effectiveSubnet, s.paths.CCDDir()); err != nil {
			return failAndRollback(fmt.Errorf("重建 CCD 节点策略失败：%w", err), false)
		}
		logs = append(logs, fmt.Sprintf("已同步 %d 个账号的 CCD 派生策略", len(plan.effectiveAccounts)))
	} else if hasUsers && s.paths.ConfigDir != "" {
		if err := s.reconcileCCDIfReadyLocked(plan.effectiveAccounts, plan.effectiveSubnet); err != nil {
			return failAndRollback(fmt.Errorf("重建 CCD 节点策略失败：%w", err), false)
		}
	}

	// Release cross-process PKI lock before starting the service daemon.
	releasePKINow()

	var warning string
	if pkiExpiredWarning != "" {
		warning = pkiExpiredWarning
		logs = append(logs, pkiExpiredWarning)
	}
	if snap.wasRunning {
		if pkiExpiredWarning != "" {
			logs = append(logs, "因恢复的 PKI 证书已过期，服务保持停止状态；请续签证书后再启动服务")
		} else {
			s.invalidateSessionsCacheLocked()
			if err := s.serviceCtl.Start(defaultServiceStartTimeout); err != nil {
				return failAndRollback(fmt.Errorf("导入备份后重启服务失败：%w", err), true)
			}
			logs = append(logs, "已自动重启 OpenVPN 服务使恢复的数据立即生效")
			_, _, warning = s.waitForAppliedPortsReadyLocked(s.postStartTimeoutLocked())
		}
	}

	return MutationResult{Warning: warning, Logs: logs}, nil
}

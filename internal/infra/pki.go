package infra

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ovpn-manager/internal/domain"
)

const (
	caValidDays     = 3650
	serverValidDays = 825
	taKeyBytes      = 256 // 2048-bit OpenVPN static key V1
	taKeyHeader     = "-----BEGIN OpenVPN Static key V1-----"
	taKeyFooter     = "-----END OpenVPN Static key V1-----"
)

var (
	pkiAllFiles    = []string{"ca.key", "ca.crt", "server.key", "server.crt", "ta.key"}
	pkiDeployFiles = []string{"ca.crt", "server.crt", "server.key", "ta.key"}
)

// PKIStore manages ECDSA P-256 CA/server certificates and tls-crypt ta.key using Go stdlib only.
type PKIStore struct {
	ACL         ACLManager
	Now         func() time.Time
	writeFileFn func(dst string, data []byte, mode os.FileMode, preReplaceHook func(tmpPath string) error) error
}

func (s *PKIStore) writeBytes(dst string, data []byte, mode os.FileMode, preReplaceHook func(tmpPath string) error) error {
	if s != nil && s.writeFileFn != nil {
		return s.writeFileFn(dst, data, mode, preReplaceHook)
	}
	return AtomicWriteBytes(dst, data, mode, preReplaceHook)
}

func (s *PKIStore) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *PKIStore) acl() ACLManager {
	if s != nil && s.ACL != nil {
		return s.ACL
	}
	return NewSystemACLManager()
}

func randomSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	for {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, err
		}
		if n.Sign() > 0 {
			return n, nil
		}
	}
}

func subjectKeyID(pub *ecdsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	return sum[:20], nil
}

func encodePrivateKeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func encodeCertPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func generateOpenVPNStaticKeyV1() (string, error) {
	raw := make([]byte, taKeyBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	hexStr := hex.EncodeToString(raw)
	var b strings.Builder
	b.WriteString("#\n# 2048 bit OpenVPN static key\n#\n")
	b.WriteString(taKeyHeader)
	b.WriteByte('\n')
	for i := 0; i < len(hexStr); i += 32 {
		b.WriteString(hexStr[i : i+32])
		b.WriteByte('\n')
	}
	b.WriteString(taKeyFooter)
	b.WriteByte('\n')
	return b.String(), nil
}

func validateOpenVPNStaticKeyV1(pemText string) error {
	return validateOpenVPNStaticKeyV1Named(pemText, "ta.key")
}

func validateOpenVPNStaticKeyV1Named(pemText, label string) error {
	if strings.TrimSpace(label) == "" {
		label = "ta.key"
	}
	normalized := strings.ReplaceAll(pemText, "\r\n", "\n")
	start := strings.Index(normalized, taKeyHeader)
	end := strings.Index(normalized, taKeyFooter)
	if start < 0 || end < 0 || end <= start {
		return &PKIStoreError{Message: fmt.Sprintf("%s 缺少 OpenVPN Static key V1 PEM 标记。", label)}
	}
	body := normalized[start+len(taKeyHeader) : end]
	var hexDigits strings.Builder
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		hexDigits.WriteString(trimmed)
	}
	decoded, err := hex.DecodeString(hexDigits.String())
	if err != nil || len(decoded) != taKeyBytes {
		return &PKIStoreError{Message: fmt.Sprintf("%s 长度或十六进制格式无效（要求 2048 位静态密钥）。", label)}
	}
	return nil
}

func parseECDSAPrivateKeyPEM(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, &PKIStoreError{Message: "私钥不是合法 PEM 格式。"}
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		ecKey, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return nil, &PKIStoreError{Message: "私钥不是 ECDSA 类型。"}
		}
		return ecKey, nil
	}
	ecKey, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, &PKIStoreError{Message: fmt.Sprintf("解析 ECDSA 私钥失败：%v", err), Cause: err}
	}
	return ecKey, nil
}

func parseCertPEM(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, &PKIStoreError{Message: "证书不是合法 PEM CERTIFICATE 格式。"}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, &PKIStoreError{Message: fmt.Sprintf("解析 X.509 证书失败：%v", err), Cause: err}
	}
	return cert, nil
}

func issueServerCert(now time.Time, caCert *x509.Certificate, caKey *ecdsa.PrivateKey) (*ecdsa.PrivateKey, []byte, error) {
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return nil, nil, err
	}
	ski, err := subjectKeyID(&srvKey.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	notAfter := now.AddDate(0, 0, serverValidDays)
	if notAfter.After(caCert.NotAfter) {
		notAfter = caCert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "server"},
		DNSNames:              []string{"server"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  false,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SubjectKeyId:          ski,
		AuthorityKeyId:        caCert.SubjectKeyId,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	return srvKey, der, nil
}

func anyPKIFileExists(dir string, names []string) (bool, error) {
	for _, name := range names {
		p := filepath.Join(dir, name)
		if err := CheckNotReparsePoint(p); err != nil {
			return false, err
		}
		if _, err := os.Lstat(p); err == nil {
			return true, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
	}
	return false, nil
}

type fileSnapshot struct {
	existed    bool
	unreadable bool
	data       []byte
}

func snapshotPKIFiles(dir string, names []string) (map[string]fileSnapshot, error) {
	snaps := make(map[string]fileSnapshot, len(names))
	for _, name := range names {
		p := filepath.Join(dir, name)
		raw, err := ReadRegularFile(p, 256*1024)
		if err == nil {
			snaps[name] = fileSnapshot{existed: true, data: raw}
		} else if errors.Is(err, fs.ErrNotExist) {
			snaps[name] = fileSnapshot{existed: false}
		} else {
			snaps[name] = fileSnapshot{existed: true, unreadable: true}
			return snaps, fmt.Errorf("拍摄回滚快照失败（%s）：%w", p, err)
		}
	}
	return snaps, nil
}

func rollbackPKIFiles(dir string, written []string, snaps map[string]fileSnapshot, aclHook func(string) error) {
	for i := len(written) - 1; i >= 0; i-- {
		name := written[i]
		p := filepath.Join(dir, name)
		snap := snaps[name]
		if snap.unreadable {
			// Never delete a file that existed before the transaction but could not be read.
			continue
		}
		if snap.existed {
			_ = AtomicWriteBytes(p, snap.data, 0o600, aclHook)
		} else {
			_ = os.Remove(p)
		}
	}
}

// InitPKI generates a fresh ECDSA P-256 CA (3650d), server certificate (825d), and 2048-bit ta.key.
func (s *PKIStore) InitPKI(pkiDir, backupDir string, allowOverwrite bool) (string, error) {
	if _, err := EnsureManagedServerDir(pkiDir); err != nil {
		return "", err
	}
	exists, err := anyPKIFileExists(pkiDir, pkiAllFiles)
	if err != nil {
		return "", err
	}

	var backupPath string
	if exists {
		if !allowOverwrite {
			return "", &PKIStoreError{Message: "PKI 目录已存在证书或密钥，若需重新初始化请先确认覆盖（将自动备份旧证书）。"}
		}
		if backupDir != "" {
			backupPath, err = BackupPath(pkiDir, backupDir, "pki", s.acl().LockPrivateDir)
			if err != nil {
				return "", &PKIStoreError{Message: fmt.Sprintf("覆盖初始化前备份 PKI 失败：%v", err), Cause: err}
			}
		}
	}

	if err := s.acl().LockPrivateDir(pkiDir); err != nil {
		return "", err
	}

	now := s.now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", &PKIStoreError{Message: fmt.Sprintf("生成 CA 私钥失败：%v", err), Cause: err}
	}
	caSerial, err := randomSerialNumber()
	if err != nil {
		return "", &PKIStoreError{Message: fmt.Sprintf("生成 CA 序列号失败：%v", err), Cause: err}
	}
	caSKI, err := subjectKeyID(&caKey.PublicKey)
	if err != nil {
		return "", &PKIStoreError{Message: fmt.Sprintf("计算 CA SKI 失败：%v", err), Cause: err}
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "OpenVPN-CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(0, 0, caValidDays),
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          caSKI,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return "", &PKIStoreError{Message: fmt.Sprintf("签发 CA 根证书失败：%v", err), Cause: err}
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return "", err
	}

	srvKey, srvDER, err := issueServerCert(now, caCert, caKey)
	if err != nil {
		return "", &PKIStoreError{Message: fmt.Sprintf("签发服务端证书失败：%v", err), Cause: err}
	}
	taKeyText, err := generateOpenVPNStaticKeyV1()
	if err != nil {
		return "", &PKIStoreError{Message: fmt.Sprintf("生成 ta.key 失败：%v", err), Cause: err}
	}

	caKeyPEM, err := encodePrivateKeyPEM(caKey)
	if err != nil {
		return "", err
	}
	srvKeyPEM, err := encodePrivateKeyPEM(srvKey)
	if err != nil {
		return "", err
	}

	writes := []struct {
		name string
		data []byte
	}{
		{"ca.key", caKeyPEM},
		{"ca.crt", encodeCertPEM(caDER)},
		{"server.key", srvKeyPEM},
		{"server.crt", encodeCertPEM(srvDER)},
		{"ta.key", []byte(taKeyText)},
	}
	snaps, snapErr := snapshotPKIFiles(pkiDir, pkiAllFiles)
	if snapErr != nil {
		return "", &PKIStoreError{Message: snapErr.Error(), Cause: snapErr}
	}
	written := make([]string, 0, len(writes))
	for _, w := range writes {
		if err := s.writeBytes(filepath.Join(pkiDir, w.name), w.data, 0o600, s.acl().LockPrivateFile); err != nil {
			rollbackPKIFiles(pkiDir, written, snaps, s.acl().LockPrivateFile)
			return "", &PKIStoreError{Message: fmt.Sprintf("写入 %s 失败（已自动回滚）：%v", w.name, err), Cause: err}
		}
		written = append(written, w.name)
	}
	return backupPath, nil
}

// RenewServerCert rotates server.key and re-issues an 825-day server.crt while keeping CA and ta.key unchanged.
func (s *PKIStore) RenewServerCert(pkiDir, backupDir string) (string, error) {
	caKeyBytes, err := ReadRegularFile(filepath.Join(pkiDir, "ca.key"), 64*1024)
	if err != nil {
		return "", &PKIStoreError{Message: "缺少 CA 私钥 ca.key，请先初始化 PKI。", Cause: err}
	}
	caCertBytes, err := ReadRegularFile(filepath.Join(pkiDir, "ca.crt"), 64*1024)
	if err != nil {
		return "", &PKIStoreError{Message: "缺少 CA 根证书 ca.crt，请先初始化 PKI。", Cause: err}
	}
	taKeyBytesRaw, err := ReadRegularFile(filepath.Join(pkiDir, "ta.key"), 64*1024)
	if err != nil {
		return "", &PKIStoreError{Message: "缺少控制通道密钥 ta.key，请先初始化 PKI。", Cause: err}
	}
	if err := validateOpenVPNStaticKeyV1(string(taKeyBytesRaw)); err != nil {
		return "", err
	}

	caKey, err := parseECDSAPrivateKeyPEM(caKeyBytes)
	if err != nil {
		return "", err
	}
	caCert, err := parseCertPEM(caCertBytes)
	if err != nil {
		return "", err
	}
	if !caCert.IsCA {
		return "", &PKIStoreError{Message: "ca.crt 缺少 CA 基本约束，无法签发服务端证书。"}
	}
	if !caKey.PublicKey.Equal(caCert.PublicKey) {
		return "", &PKIStoreError{Message: "ca.key 与 ca.crt 公私钥不匹配。"}
	}
	now := s.now().UTC()
	if now.Before(caCert.NotBefore) {
		return "", &PKIStoreError{Message: "当前系统时间早于 CA 根证书生效时间，请校准系统时钟后再续签服务端证书。"}
	}
	if !now.Before(caCert.NotAfter) || caCert.NotAfter.Sub(now) < time.Minute {
		return "", &PKIStoreError{Message: "CA 根证书已过期或即将失效，请重新初始化 PKI。"}
	}

	var backupPath string
	if backupDir != "" {
		backupPath, err = BackupPath(pkiDir, backupDir, "pki-renew", s.acl().LockPrivateDir)
		if err != nil {
			return "", &PKIStoreError{Message: fmt.Sprintf("续签前备份旧证书失败：%v", err), Cause: err}
		}
	}

	// Capture existing server.key so a partial failure writing server.crt can roll back cleanly.
	keyPath := filepath.Join(pkiDir, "server.key")
	crtPath := filepath.Join(pkiDir, "server.crt")
	prevKeyBytes, prevKeyErr := ReadRegularFile(keyPath, 128*1024)
	hadPrevKey := prevKeyErr == nil

	srvKey, srvDER, err := issueServerCert(now, caCert, caKey)
	if err != nil {
		return "", &PKIStoreError{Message: fmt.Sprintf("重新签发服务端证书失败：%v", err), Cause: err}
	}
	srvKeyPEM, err := encodePrivateKeyPEM(srvKey)
	if err != nil {
		return "", err
	}

	if err := s.writeBytes(keyPath, srvKeyPEM, 0o600, s.acl().LockPrivateFile); err != nil {
		return "", &PKIStoreError{Message: fmt.Sprintf("写入新服务端私钥失败：%v", err), Cause: err}
	}
	if err := s.writeBytes(crtPath, encodeCertPEM(srvDER), 0o600, s.acl().LockPrivateFile); err != nil {
		if hadPrevKey {
			_ = AtomicWriteBytes(keyPath, prevKeyBytes, 0o600, s.acl().LockPrivateFile)
		} else {
			_ = os.Remove(keyPath)
		}
		return "", &PKIStoreError{Message: fmt.Sprintf("写入新服务端证书失败（已自动回滚私钥）：%v", err), Cause: err}
	}
	return backupPath, nil
}

// InspectPKI parses and cryptographically validates CA, server cert/key match, chain trust, and ta.key.
func (s *PKIStore) InspectPKI(pkiDir string) domain.CertSummary {
	summary := domain.CertSummary{
		CADaysLeft:     -1,
		ServerDaysLeft: -1,
	}

	rawFiles := make(map[string][]byte, len(pkiAllFiles))
	for _, name := range pkiAllFiles {
		data, err := ReadRegularFile(filepath.Join(pkiDir, name), 128*1024)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			summary.Present = true
			summary.Detail = fmt.Sprintf("读取 %s 失败：%v", name, err)
			return summary
		}
		rawFiles[name] = data
	}

	return s.InspectPKIBytes(rawFiles)
}

// InspectPKIBytes parses and cryptographically validates CA, server cert/key match, chain trust,
// and ta.key directly in memory without writing any key material to disk.
func (s *PKIStore) InspectPKIBytes(rawFiles map[string][]byte) domain.CertSummary {
	summary, _, _ := s.InspectPKIBytesStructural(rawFiles)
	return summary
}

// InspectPKIBytesStructural validates PKI file completeness, keypair matching, ta.key format,
// and cryptographic CA->server signature chain. structuralValid is true even when a certificate
// has expired (expired=true, summary.Valid=false), enabling disaster-recovery backup restoration.
func (s *PKIStore) InspectPKIBytesStructural(rawFiles map[string][]byte) (summary domain.CertSummary, structuralValid bool, expired bool) {
	summary = domain.CertSummary{
		CADaysLeft:     -1,
		ServerDaysLeft: -1,
	}

	presentCount := 0
	for _, name := range pkiAllFiles {
		if _, ok := rawFiles[name]; ok {
			presentCount++
		}
	}

	if presentCount == 0 {
		summary.Detail = "尚未初始化 PKI 证书与密钥。"
		return summary, false, false
	}
	summary.Present = true
	for _, name := range pkiAllFiles {
		if _, ok := rawFiles[name]; !ok {
			summary.Detail = fmt.Sprintf("PKI 文件不完整，缺少 %s。", name)
			return summary, false, false
		}
	}

	caCert, err := parseCertPEM(rawFiles["ca.crt"])
	if err != nil {
		summary.Detail = fmt.Sprintf("ca.crt 无效：%v", err)
		return summary, false, false
	}
	caKey, err := parseECDSAPrivateKeyPEM(rawFiles["ca.key"])
	if err != nil {
		summary.Detail = fmt.Sprintf("ca.key 无效：%v", err)
		return summary, false, false
	}
	srvCert, err := parseCertPEM(rawFiles["server.crt"])
	if err != nil {
		summary.Detail = fmt.Sprintf("server.crt 无效：%v", err)
		return summary, false, false
	}
	srvKey, err := parseECDSAPrivateKeyPEM(rawFiles["server.key"])
	if err != nil {
		summary.Detail = fmt.Sprintf("server.key 无效：%v", err)
		return summary, false, false
	}

	now := s.now().UTC()
	summary.CASubject = caCert.Subject.String()
	summary.CANotAfter = caCert.NotAfter.In(time.Local).Format("2006-01-02")
	summary.CADaysLeft = certDaysLeft(caCert.NotAfter, now)
	summary.ServerSubject = srvCert.Subject.String()
	summary.ServerNotBefore = srvCert.NotBefore.In(time.Local).Format("2006-01-02")
	summary.ServerNotAfter = srvCert.NotAfter.In(time.Local).Format("2006-01-02")
	summary.ServerDaysLeft = certDaysLeft(srvCert.NotAfter, now)

	if !caCert.IsCA {
		summary.Detail = "ca.crt 缺少 CA 标志。"
		return summary, false, false
	}
	if !caKey.PublicKey.Equal(caCert.PublicKey) {
		summary.Detail = "ca.key 与 ca.crt 公私钥不匹配。"
		return summary, false, false
	}
	if !srvKey.PublicKey.Equal(srvCert.PublicKey) {
		summary.Detail = "server.key 与 server.crt 公私钥不匹配。"
		return summary, false, false
	}
	if err := validateOpenVPNStaticKeyV1(string(rawFiles["ta.key"])); err != nil {
		summary.Detail = err.Error()
		return summary, false, false
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	if _, err := srvCert.Verify(x509.VerifyOptions{
		DNSName:     "server",
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		verifyAt := srvCert.NotBefore
		if caCert.NotBefore.After(verifyAt) {
			verifyAt = caCert.NotBefore
		}
		if _, histErr := srvCert.Verify(x509.VerifyOptions{
			DNSName:     "server",
			Roots:       roots,
			CurrentTime: verifyAt,
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); histErr == nil {
			summary.Detail = fmt.Sprintf("服务端证书链校验失败：%v", err)
			return summary, true, true
		}
		summary.Detail = fmt.Sprintf("服务端证书链校验失败：%v", err)
		return summary, false, false
	}

	summary.Valid = true
	if summary.ServerDaysLeft == 0 {
		summary.Detail = "证书链与密钥校验正常（服务端证书今日到期，不足 24 小时）"
	} else {
		summary.Detail = fmt.Sprintf("证书链与密钥校验正常（服务端证书剩余 %d 天）", summary.ServerDaysLeft)
	}
	return summary, true, false
}

func certDaysLeft(notAfter, now time.Time) int {
	rem := notAfter.Sub(now)
	if rem <= 0 {
		return -1 - int((-rem)/(24*time.Hour))
	}
	return int(rem / (24 * time.Hour))
}

// SyncPKIToConfigDir copies ca.crt, server.crt, server.key, and ta.key (never ca.key) to configDir.
func (s *PKIStore) SyncPKIToConfigDir(pkiDir, configDir string) error {
	summary := s.InspectPKI(pkiDir)
	if !summary.Valid {
		return &PKIStoreError{Message: fmt.Sprintf("PKI 状态异常，拒绝同步：%s", summary.Detail)}
	}
	if _, err := EnsureManagedServerDir(configDir); err != nil {
		return err
	}
	payloads := make(map[string][]byte, len(pkiDeployFiles))
	for _, name := range pkiDeployFiles {
		raw, err := ReadRegularFile(filepath.Join(pkiDir, name), 256*1024)
		if err != nil {
			return &PKIStoreError{Message: fmt.Sprintf("读取 %s 失败：%v", name, err), Cause: err}
		}
		payloads[name] = raw
	}

	snaps, snapErr := snapshotPKIFiles(configDir, pkiDeployFiles)
	if snapErr != nil {
		return &PKIStoreError{Message: snapErr.Error(), Cause: snapErr}
	}
	written := make([]string, 0, len(pkiDeployFiles))
	for _, name := range pkiDeployFiles {
		dst := filepath.Join(configDir, name)
		if err := s.writeBytes(dst, payloads[name], 0o600, s.acl().GrantServiceRead); err != nil {
			rollbackPKIFiles(configDir, written, snaps, s.acl().GrantServiceRead)
			return &PKIStoreError{Message: fmt.Sprintf("同步 %s 至配置目录失败（已自动回滚）：%v", name, err), Cause: err}
		}
		written = append(written, name)
	}
	return nil
}

// CheckDeployedPKIMatches compares SHA-256 of deployed PKI files in configDir against pkiDir.
func (s *PKIStore) CheckDeployedPKIMatches(pkiDir, configDir string) (bool, error) {
	if configDir == "" {
		return false, nil
	}
	for _, name := range pkiDeployFiles {
		srcHash, err := SHA256File(filepath.Join(pkiDir, name))
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return false, nil
			}
			return false, err
		}
		dstHash, err := SHA256File(filepath.Join(configDir, name))
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return false, nil
			}
			return false, err
		}
		if srcHash != dstHash {
			return false, nil
		}
	}
	return true, nil
}

// ReadClientPKIMaterials loads ca.crt and ta.key PEM text for client configuration bundling.
func (s *PKIStore) ReadClientPKIMaterials(pkiDir string) (caPEM, taKeyPEM string, err error) {
	summary := s.InspectPKI(pkiDir)
	if !summary.Valid {
		return "", "", &PKIStoreError{Message: fmt.Sprintf("PKI 无效，无法导出客户端配置：%s", summary.Detail)}
	}
	caBytes, err := ReadRegularFile(filepath.Join(pkiDir, "ca.crt"), 128*1024)
	if err != nil {
		return "", "", err
	}
	taBytes, err := ReadRegularFile(filepath.Join(pkiDir, "ta.key"), 128*1024)
	if err != nil {
		return "", "", err
	}
	return string(caBytes), string(taBytes), nil
}

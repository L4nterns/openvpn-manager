package bundled

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type RuntimeKind string

const (
	KindClient RuntimeKind = "client"
	KindServer RuntimeKind = "server"

	ManifestFilename = "manifest.json"
	SchemaVersion    = 1

	RelOpenVPNExe   = "bin/openvpn.exe"
	RelLibCryptoDLL = "bin/libcrypto-3-x64.dll"
	RelLibSSLDLL    = "bin/libssl-3-x64.dll"
	RelLibPKCS11DLL = "bin/libpkcs11-helper-1.dll"
	RelVCRuntimeDLL = "bin/vcruntime140.dll"
	RelTapctlExe    = "bin/tapctl.exe"
	RelDriverInf    = "driver/ovpn-dco.inf"
	RelDriverCat    = "driver/ovpn-dco.cat"
	RelDriverSys    = "driver/ovpn-dco.sys"
	RelTapDriverInf = "driver-tap/OemVista.inf"
	RelTapDriverCat = "driver-tap/tap0901.cat"
	RelTapDriverSys = "driver-tap/tap0901.sys"
	RelLicenseTxt   = "license.txt"

	RelLinuxOpenVPNBin      = "bin/openvpn"
	RelLinuxLicenseTxt      = "LICENSE-THIRD-PARTY.txt"
	BundledOpenVPNVersion   = "OpenVPN 2.7.10"
	BundledTapDriverVersion = "9.27.0.0"
)

var (
	ErrInvalidManifest   = errors.New("运行时清单 manifest.json 无效")
	ErrIntegrityFailed   = errors.New("运行时资源 SHA-256 完整性校验失败")
	ErrFileNotInBundle   = errors.New("运行时压缩包中缺少指定文件")
	ErrUnsafeBundlePath  = errors.New("运行时压缩包包含非法相对路径")
	ErrRuntimeNotBundled = errors.New("当前目标平台未内嵌桌面二进制运行时")
)

var deterministicZipModTime = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)

type RuntimeFileEntry struct {
	Path   string `json:"path"`
	Role   string `json:"role"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type RuntimeManifest struct {
	SchemaVersion int                `json:"schema_version"`
	Kind          RuntimeKind        `json:"kind"`
	DriverVersion string             `json:"driver_version,omitempty"`
	Files         []RuntimeFileEntry `json:"files"`
}

type SourceFile struct {
	RelPath string
	Role    string
	Data    []byte
}

func validateRelPath(rel string) error {
	if rel == "" || strings.ContainsRune(rel, '\\') || strings.ContainsRune(rel, ':') {
		return fmt.Errorf("%w: %q", ErrUnsafeBundlePath, rel)
	}
	if strings.HasPrefix(rel, "/") {
		return fmt.Errorf("%w: %q", ErrUnsafeBundlePath, rel)
	}
	cleaned := path.Clean(rel)
	if cleaned != rel || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return fmt.Errorf("%w: %q", ErrUnsafeBundlePath, rel)
	}
	return nil
}

// BuildDeterministicZip produces a byte-reproducible deflate archive with an embedded manifest.json.
func BuildDeterministicZip(kind RuntimeKind, driverVersion string, files []SourceFile) ([]byte, RuntimeManifest, error) {
	if kind != KindClient && kind != KindServer {
		return nil, RuntimeManifest{}, fmt.Errorf("%w: unsupported kind %q", ErrInvalidManifest, kind)
	}
	sorted := make([]SourceFile, len(files))
	copy(sorted, files)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].RelPath < sorted[j].RelPath
	})

	seen := make(map[string]struct{}, len(sorted))
	entries := make([]RuntimeFileEntry, 0, len(sorted))
	for _, f := range sorted {
		if err := validateRelPath(f.RelPath); err != nil {
			return nil, RuntimeManifest{}, err
		}
		if f.RelPath == ManifestFilename {
			return nil, RuntimeManifest{}, fmt.Errorf("%w: reserved filename %s", ErrInvalidManifest, ManifestFilename)
		}
		if _, dup := seen[f.RelPath]; dup {
			return nil, RuntimeManifest{}, fmt.Errorf("%w: duplicate entry %s", ErrInvalidManifest, f.RelPath)
		}
		seen[f.RelPath] = struct{}{}
		sum := sha256.Sum256(f.Data)
		entries = append(entries, RuntimeFileEntry{
			Path:   f.RelPath,
			Role:   f.Role,
			Size:   int64(len(f.Data)),
			SHA256: hex.EncodeToString(sum[:]),
		})
	}

	manifest := RuntimeManifest{
		SchemaVersion: SchemaVersion,
		Kind:          kind,
		DriverVersion: driverVersion,
		Files:         entries,
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, RuntimeManifest{}, err
	}
	manifestBytes = append(manifestBytes, '\n')

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	zw.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(out, flate.BestCompression)
	})

	writeEntry := func(name string, content []byte) error {
		hdr := &zip.FileHeader{
			Name:     name,
			Method:   zip.Deflate,
			Modified: deterministicZipModTime,
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		_, err = w.Write(content)
		return err
	}

	for _, f := range sorted {
		if err := writeEntry(f.RelPath, f.Data); err != nil {
			_ = zw.Close()
			return nil, RuntimeManifest{}, err
		}
	}
	if err := writeEntry(ManifestFilename, manifestBytes); err != nil {
		_ = zw.Close()
		return nil, RuntimeManifest{}, err
	}
	if err := zw.Close(); err != nil {
		return nil, RuntimeManifest{}, err
	}
	return buf.Bytes(), manifest, nil
}

type archiveSource struct {
	files map[string]*zip.File
}

func openZipSource(zipBytes []byte) (*archiveSource, RuntimeManifest, error) {
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, RuntimeManifest{}, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	files := make(map[string]*zip.File, len(zr.File))
	for _, zf := range zr.File {
		if err := validateRelPath(zf.Name); err != nil {
			return nil, RuntimeManifest{}, err
		}
		if _, dup := files[zf.Name]; dup {
			return nil, RuntimeManifest{}, fmt.Errorf("%w: duplicate zip entry %s", ErrInvalidManifest, zf.Name)
		}
		files[zf.Name] = zf
	}

	mfFile, ok := files[ManifestFilename]
	if !ok {
		return nil, RuntimeManifest{}, fmt.Errorf("%w: 缺少 %s", ErrInvalidManifest, ManifestFilename)
	}
	rc, err := mfFile.Open()
	if err != nil {
		return nil, RuntimeManifest{}, err
	}
	const maxManifestBytes = 2 << 20
	mfBytes, err := io.ReadAll(io.LimitReader(rc, maxManifestBytes+1))
	_ = rc.Close()
	if err != nil {
		return nil, RuntimeManifest{}, err
	}
	if len(mfBytes) > maxManifestBytes {
		return nil, RuntimeManifest{}, fmt.Errorf("%w: 清单文件超出上限", ErrInvalidManifest)
	}

	var manifest RuntimeManifest
	if err := json.Unmarshal(mfBytes, &manifest); err != nil {
		return nil, RuntimeManifest{}, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	if manifest.SchemaVersion != SchemaVersion || (manifest.Kind != KindClient && manifest.Kind != KindServer) {
		return nil, RuntimeManifest{}, fmt.Errorf("%w: schema=%d kind=%q", ErrInvalidManifest, manifest.SchemaVersion, manifest.Kind)
	}
	if len(manifest.Files) == 0 {
		return nil, RuntimeManifest{}, fmt.Errorf("%w: 清单文件列表为空", ErrInvalidManifest)
	}
	for _, entry := range manifest.Files {
		if err := validateRelPath(entry.Path); err != nil {
			return nil, RuntimeManifest{}, err
		}
		if entry.Size < 0 || len(entry.SHA256) != 64 {
			return nil, RuntimeManifest{}, fmt.Errorf("%w: 条目元数据无效 %s", ErrInvalidManifest, entry.Path)
		}
		if _, err := hex.DecodeString(entry.SHA256); err != nil {
			return nil, RuntimeManifest{}, fmt.Errorf("%w: SHA-256 格式无效 %s", ErrInvalidManifest, entry.Path)
		}
		if _, exists := files[entry.Path]; !exists {
			return nil, RuntimeManifest{}, fmt.Errorf("%w: %s", ErrFileNotInBundle, entry.Path)
		}
	}

	return &archiveSource{files: files}, manifest, nil
}

// Bundle provides verified read-only access and idempotent extraction of embedded OpenVPN runtime assets.
type Bundle struct {
	manifest    RuntimeManifest
	fingerprint string
	entries     map[string]RuntimeFileEntry
	zipFiles    map[string]*zip.File
}

func newBundle(manifest RuntimeManifest, zipFiles map[string]*zip.File) (*Bundle, error) {
	sort.Slice(manifest.Files, func(i, j int) bool {
		return manifest.Files[i].Path < manifest.Files[j].Path
	})
	entries := make(map[string]RuntimeFileEntry, len(manifest.Files))
	for _, e := range manifest.Files {
		entries[e.Path] = e
	}
	canon, err := json.Marshal(manifest)
	if err != nil {
		return nil, err
	}
	fp := sha256.Sum256(canon)
	return &Bundle{
		manifest:    manifest,
		fingerprint: hex.EncodeToString(fp[:]),
		entries:     entries,
		zipFiles:    zipFiles,
	}, nil
}

func OpenSingleArchive(zipBytes []byte) (*Bundle, error) {
	src, manifest, err := openZipSource(zipBytes)
	if err != nil {
		return nil, err
	}
	zfMap := make(map[string]*zip.File, len(manifest.Files))
	for _, e := range manifest.Files {
		zfMap[e.Path] = src.files[e.Path]
	}
	return newBundle(manifest, zfMap)
}

func (b *Bundle) Manifest() RuntimeManifest {
	cp := b.manifest
	cp.Files = append([]RuntimeFileEntry(nil), b.manifest.Files...)
	return cp
}

func (b *Bundle) Fingerprint() string {
	return b.fingerprint
}

func (b *Bundle) ReadFile(relPath string) ([]byte, error) {
	rc, entry, err := b.OpenEntry(relPath)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(rc, entry.Size+1))
	_ = rc.Close()
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != entry.Size {
		return nil, fmt.Errorf("%w: %s 大小不匹配（期望 %d，实际 %d）", ErrIntegrityFailed, relPath, entry.Size, len(data))
	}
	sum := sha256.Sum256(data)
	gotHex := hex.EncodeToString(sum[:])
	if !strings.EqualFold(gotHex, entry.SHA256) {
		return nil, fmt.Errorf("%w: %s 摘要不匹配", ErrIntegrityFailed, relPath)
	}
	return data, nil
}

// OpenEntry opens a streaming reader for a manifest-listed file inside the bundle.
func (b *Bundle) OpenEntry(relPath string) (io.ReadCloser, RuntimeFileEntry, error) {
	if err := validateRelPath(relPath); err != nil {
		return nil, RuntimeFileEntry{}, err
	}
	entry, ok := b.entries[relPath]
	if !ok {
		return nil, RuntimeFileEntry{}, fmt.Errorf("%w: %s", ErrFileNotInBundle, relPath)
	}
	zf := b.zipFiles[relPath]
	rc, err := zf.Open()
	if err != nil {
		return nil, RuntimeFileEntry{}, err
	}
	return rc, entry, nil
}

func (b *Bundle) Verify() error {
	for _, entry := range b.manifest.Files {
		if _, err := b.ReadFile(entry.Path); err != nil {
			return err
		}
	}
	return nil
}

func fileMatchesEntry(dstPath string, entry RuntimeFileEntry) bool {
	info, err := os.Lstat(dstPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() != entry.Size {
		return false
	}
	f, err := os.Open(dstPath)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	return strings.EqualFold(hex.EncodeToString(h.Sum(nil)), entry.SHA256)
}

func atomicWriteBytes(dstPath string, data []byte) error {
	parent := filepath.Dir(dstPath)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(parent, ".ovpn-rt-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dstPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ExtractToDir verifies and extracts all bundled files and manifest.json idempotently into destDir.
func (b *Bundle) ExtractToDir(destDir string) error {
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(absDest, 0o755); err != nil {
		return err
	}

	for _, entry := range b.manifest.Files {
		target := filepath.Join(absDest, filepath.FromSlash(entry.Path))
		rel, err := filepath.Rel(absDest, target)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("%w: %s", ErrUnsafeBundlePath, entry.Path)
		}
		if fileMatchesEntry(target, entry) {
			continue
		}
		data, err := b.ReadFile(entry.Path)
		if err != nil {
			return err
		}
		if err := atomicWriteBytes(target, data); err != nil {
			return err
		}
	}

	mfBytes, err := json.MarshalIndent(b.manifest, "", "  ")
	if err != nil {
		return err
	}
	mfBytes = append(mfBytes, '\n')
	return atomicWriteBytes(filepath.Join(absDest, ManifestFilename), mfBytes)
}

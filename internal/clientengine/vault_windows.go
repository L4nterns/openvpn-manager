//go:build windows

package clientengine

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"ovpn-manager/internal/infra"
)

const (
	vaultProtectionWindowsDPAPI = "windows-dpapi"
)

type windowsVaultEnvelope struct {
	Version    int    `json:"version"`
	Protection string `json:"protection"`
	PayloadB64 string `json:"payload_b64"`
}

func VaultProtectionMode() string {
	return vaultProtectionWindowsDPAPI
}

func DefaultVaultDir() string {
	if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
		return filepath.Join(localAppData, "EnterpriseVPN", "client")
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, "EnterpriseVPN", "client")
	}
	return filepath.Join(os.TempDir(), "EnterpriseVPN", "client")
}

// ProtectBytes encrypts data using Windows DPAPI scoped to the current user without UI prompts.
func ProtectBytes(plain, entropy []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, errors.New("待加密凭据内容为空")
	}
	inBlob := windows.DataBlob{
		Size: uint32(len(plain)),
		Data: &plain[0],
	}
	var entropyBlob *windows.DataBlob
	if len(entropy) > 0 {
		entropyBlob = &windows.DataBlob{
			Size: uint32(len(entropy)),
			Data: &entropy[0],
		}
	}
	desc, _ := windows.UTF16PtrFromString("EnterpriseVPN Client Vault")

	var outBlob windows.DataBlob
	err := windows.CryptProtectData(
		&inBlob,
		desc,
		entropyBlob,
		0,
		nil,
		windows.CRYPTPROTECT_UI_FORBIDDEN,
		&outBlob,
	)
	runtime.KeepAlive(plain)
	runtime.KeepAlive(entropy)
	if err != nil {
		return nil, fmt.Errorf("Windows DPAPI 加密失败: %w", err)
	}
	defer func() {
		if outBlob.Data != nil {
			_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))
		}
	}()

	src := unsafe.Slice(outBlob.Data, outBlob.Size)
	out := make([]byte, len(src))
	copy(out, src)
	return out, nil
}

// UnprotectBytes decrypts a Windows DPAPI blob created by ProtectBytes under the same user account.
func UnprotectBytes(cipher, entropy []byte) ([]byte, error) {
	if len(cipher) == 0 {
		return nil, errors.New("加密凭据内容为空")
	}
	inBlob := windows.DataBlob{
		Size: uint32(len(cipher)),
		Data: &cipher[0],
	}
	var entropyBlob *windows.DataBlob
	if len(entropy) > 0 {
		entropyBlob = &windows.DataBlob{
			Size: uint32(len(entropy)),
			Data: &entropy[0],
		}
	}

	var outBlob windows.DataBlob
	err := windows.CryptUnprotectData(
		&inBlob,
		nil,
		entropyBlob,
		0,
		nil,
		windows.CRYPTPROTECT_UI_FORBIDDEN,
		&outBlob,
	)
	runtime.KeepAlive(cipher)
	runtime.KeepAlive(entropy)
	if err != nil {
		return nil, fmt.Errorf("Windows DPAPI 解密失败: %w", err)
	}
	defer func() {
		if outBlob.Data != nil {
			zeroBytes(unsafe.Slice(outBlob.Data, outBlob.Size))
			_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))
		}
	}()

	src := unsafe.Slice(outBlob.Data, outBlob.Size)
	out := make([]byte, len(src))
	copy(out, src)
	return out, nil
}

func hasReparsePoint(p string) (bool, error) {
	ptr, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return false, err
	}
	attrs, err := windows.GetFileAttributes(ptr)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return false, nil
		}
		return false, err
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0, nil
}

func ensureNoReparseInChain(dir string) error {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	clean := filepath.Clean(absDir)
	vol := filepath.VolumeName(clean)
	rest := strings.TrimPrefix(clean, vol)
	rest = strings.TrimLeft(rest, `\/`)
	cur := vol + string(filepath.Separator)
	for _, seg := range strings.Split(rest, string(filepath.Separator)) {
		if seg == "" {
			continue
		}
		cur = filepath.Join(cur, seg)
		isRP, err := hasReparsePoint(cur)
		if err != nil {
			return err
		}
		if isRP {
			return fmt.Errorf("%w: %s", ErrVaultUnsafePath, cur)
		}
	}
	return nil
}

func (s *VaultStore) Load(profileHash string) (VaultData, error) {
	p, err := s.filePath(profileHash)
	if err != nil {
		return VaultData{}, err
	}
	if err := ensureNoReparseInChain(s.BaseDir); err != nil {
		return VaultData{}, err
	}
	if isRP, err := hasReparsePoint(p); err != nil {
		return VaultData{}, err
	} else if isRP {
		return VaultData{}, fmt.Errorf("%w: %s", ErrVaultUnsafePath, p)
	}

	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return VaultData{}, nil
		}
		return VaultData{}, fmt.Errorf("读取本机凭据保险箱失败: %w", err)
	}

	var env windowsVaultEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return VaultData{}, fmt.Errorf("解析本机凭据保险箱格式失败: %w", err)
	}
	if env.Version != 1 || env.Protection != vaultProtectionWindowsDPAPI || env.PayloadB64 == "" {
		return VaultData{}, errors.New("本机凭据保险箱版本或加密类型不受支持")
	}
	cipher, err := base64.StdEncoding.DecodeString(env.PayloadB64)
	if err != nil {
		return VaultData{}, fmt.Errorf("解码本机凭据密文失败: %w", err)
	}
	plain, err := UnprotectBytes(cipher, vaultEntropy(profileHash))
	if err != nil {
		return VaultData{}, err
	}
	defer zeroBytes(plain)

	var data VaultData
	if err := json.Unmarshal(plain, &data); err != nil {
		return VaultData{}, fmt.Errorf("解析凭据内容失败: %w", err)
	}
	return data.Sanitized(), nil
}

func (s *VaultStore) Save(profileHash string, data VaultData) error {
	p, err := s.filePath(profileHash)
	if err != nil {
		return err
	}
	if err := ensureNoReparseInChain(s.BaseDir); err != nil {
		return err
	}
	if err := os.MkdirAll(s.BaseDir, 0o700); err != nil {
		return fmt.Errorf("创建本机凭据目录失败: %w", err)
	}
	if isRP, err := hasReparsePoint(p); err != nil {
		return err
	} else if isRP {
		return fmt.Errorf("%w: %s", ErrVaultUnsafePath, p)
	}

	plain, err := json.Marshal(data.Sanitized())
	if err != nil {
		return err
	}
	defer zeroBytes(plain)

	cipher, err := ProtectBytes(plain, vaultEntropy(profileHash))
	if err != nil {
		return err
	}
	env := windowsVaultEnvelope{
		Version:    1,
		Protection: vaultProtectionWindowsDPAPI,
		PayloadB64: base64.StdEncoding.EncodeToString(cipher),
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')

	tmp, err := os.CreateTemp(s.BaseDir, fmt.Sprintf(".vault-%d-*.tmp", os.Getpid()))
	if err != nil {
		return fmt.Errorf("创建凭据临时文件失败: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(out); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("同步本机凭据临时文件失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := replaceWindowsFileWriteThrough(tmpName, p); err != nil {
		return fmt.Errorf("写入本机凭据保险箱失败: %w", err)
	}
	cleanup = false
	return nil
}

func replaceWindowsFileWriteThrough(srcPath, dstPath string) error {
	srcPtr, err := windows.UTF16PtrFromString(srcPath)
	if err != nil {
		return err
	}
	dstPtr, err := windows.UTF16PtrFromString(dstPath)
	if err != nil {
		return err
	}
	backoffs := []time.Duration{
		25 * time.Millisecond,
		50 * time.Millisecond,
		75 * time.Millisecond,
		100 * time.Millisecond,
		125 * time.Millisecond,
		150 * time.Millisecond,
	}
	var lastErr error
	for attempt := 0; attempt <= len(backoffs); attempt++ {
		lastErr = windows.MoveFileEx(srcPtr, dstPtr, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
		if lastErr == nil || (!errors.Is(lastErr, windows.ERROR_SHARING_VIOLATION) && !errors.Is(lastErr, windows.ERROR_ACCESS_DENIED)) {
			return lastErr
		}
		if attempt < len(backoffs) {
			time.Sleep(backoffs[attempt])
		}
	}
	return lastErr
}

func (s *VaultStore) deletePlatformFile(profileHash string) error {
	p, err := s.filePath(profileHash)
	if err != nil {
		return err
	}
	absBase, err := filepath.Abs(s.BaseDir)
	if err != nil {
		return err
	}
	if err := ensureNoReparseInChain(absBase); err != nil {
		return err
	}
	absPath := filepath.Join(absBase, filepath.Base(p))
	if isRP, err := hasReparsePoint(absPath); err != nil {
		return err
	} else if isRP {
		return fmt.Errorf("%w: %s", ErrVaultUnsafePath, absPath)
	}
	if err := infra.SafeRemoveWindowsSubtree(absPath); err != nil {
		if errors.Is(err, infra.ErrReparsePoint) {
			return fmt.Errorf("%w: %s", ErrVaultUnsafePath, absPath)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

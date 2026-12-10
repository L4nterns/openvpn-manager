package clientengine

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

var (
	ErrInvalidProfileHash = errors.New("配置标识格式无效")
	ErrVaultUnsafePath    = errors.New("凭据存储路径包含不安全的符号链接或重解析点")
)

type VaultData struct {
	OverrideHost     string `json:"override_host,omitempty"`
	OverridePort     int    `json:"override_port,omitempty"`
	RememberPassword bool   `json:"remember_password"`
	AutoLogin        bool   `json:"auto_login"`
	Username         string `json:"username,omitempty"`
	Password         string `json:"password,omitempty"`
	DraftUsername    string `json:"draft_username,omitempty"`
}

func (v VaultData) Sanitized() VaultData {
	out := VaultData{
		OverrideHost:     strings.TrimSpace(v.OverrideHost),
		OverridePort:     v.OverridePort,
		RememberPassword: v.RememberPassword,
		AutoLogin:        v.AutoLogin,
		Username:         strings.TrimSpace(v.Username),
		Password:         v.Password,
		DraftUsername:    strings.TrimSpace(v.DraftUsername),
	}
	if out.OverridePort < 0 || out.OverridePort > 65535 {
		out.OverridePort = 0
	}
	if out.Username == "" {
		out.RememberPassword = false
		out.Password = ""
		out.AutoLogin = false
	}
	if !out.RememberPassword || out.Password == "" {
		out.RememberPassword = false
		out.Password = ""
		out.AutoLogin = false
	}
	if out.Username != "" && out.DraftUsername == out.Username {
		out.DraftUsername = ""
	}
	return out
}

func (v VaultData) HasSavedPassword() bool {
	return strings.TrimSpace(v.Username) != "" && v.RememberPassword && v.Password != ""
}

func (v VaultData) HasSavedCredentials() bool {
	return strings.TrimSpace(v.Username) != "" || v.HasSavedPassword()
}

func (v VaultData) HasGatewayOverride() bool {
	return strings.TrimSpace(v.OverrideHost) != "" || v.OverridePort > 0
}

func (v VaultData) IsEmpty() bool {
	return !v.HasSavedCredentials() && !v.HasGatewayOverride() && strings.TrimSpace(v.DraftUsername) == ""
}

type VaultStore struct {
	BaseDir string
}

func NewVaultStore(baseDir string) *VaultStore {
	if strings.TrimSpace(baseDir) == "" {
		baseDir = DefaultVaultDir()
	}
	return &VaultStore{BaseDir: baseDir}
}

func validateProfileHash(hash string) error {
	if len(hash) < 16 || len(hash) > 64 {
		return ErrInvalidProfileHash
	}
	for i := 0; i < len(hash); i++ {
		c := hash[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return ErrInvalidProfileHash
		}
	}
	return nil
}

func (s *VaultStore) filePath(profileHash string) (string, error) {
	if err := validateProfileHash(profileHash); err != nil {
		return "", err
	}
	if strings.TrimSpace(s.BaseDir) == "" {
		return "", fmt.Errorf("凭据存储目录未初始化")
	}
	return filepath.Join(s.BaseDir, profileHash+".json"), nil
}

func vaultEntropy(profileHash string) []byte {
	return []byte("EnterpriseVPN-ClientVault-v1:" + profileHash)
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (s *VaultStore) Delete(profileHash string) error {
	return s.deletePlatformFile(profileHash)
}

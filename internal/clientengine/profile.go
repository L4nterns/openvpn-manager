package clientengine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"ovpn-manager/internal/domain"
)

const UnboundClientNotice = "当前为未绑定网关的客户端模板程序，请从服务端管理平台导出专属客户端"

type LoadedProfile struct {
	Bound       bool                        `json:"bound"`
	Source      domain.ClientProfileSource  `json:"source,omitempty"`
	Profile     domain.ClientOverlayProfile `json:"profile"`
	ProfileHash string                      `json:"profile_hash,omitempty"`
	Error       string                      `json:"error,omitempty"`
}

func ProfileHash(p domain.ClientOverlayProfile) string {
	canon, err := json.Marshal(p)
	if err != nil {
		sum := sha256.Sum256([]byte(p.ProfileName + "|" + p.ServerHost))
		return hex.EncodeToString(sum[:16])
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:16])
}

func ResolveSelfExecutable() (string, error) {
	exePath, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("定位当前客户端可执行文件失败: %w", err)
	}
	if resolved, evalErr := filepath.EvalSymlinks(exePath); evalErr == nil && resolved != "" {
		return resolved, nil
	}
	return exePath, nil
}

func LoadSelfProfile() (*LoadedProfile, error) {
	exePath, err := ResolveSelfExecutable()
	if err != nil {
		return &LoadedProfile{Bound: false, Error: err.Error()}, err
	}
	return LoadProfileFromPath(exePath)
}

func LoadProfileFromPath(exePath string) (*LoadedProfile, error) {
	exeBytes, err := os.ReadFile(exePath)
	if err != nil {
		return &LoadedProfile{Bound: false, Error: err.Error()}, fmt.Errorf("读取客户端可执行文件失败: %w", err)
	}
	return LoadProfileFromBytes(exeBytes, filepath.Dir(exePath), os.ReadFile)
}

func LoadProfileFromBytes(exeBytes []byte, exeDir string, readFile func(string) ([]byte, error)) (*LoadedProfile, error) {
	prof, src, err := domain.LoadClientProfile(exeBytes, exeDir, readFile)
	if err != nil {
		if errors.Is(err, domain.ErrOverlayNotFound) {
			return &LoadedProfile{Bound: false}, nil
		}
		return &LoadedProfile{
			Bound: false,
			Error: err.Error(),
		}, err
	}
	return &LoadedProfile{
		Bound:       true,
		Source:      src,
		Profile:     *prof,
		ProfileHash: ProfileHash(*prof),
	}, nil
}

func VerifyProfileFromPath(exePath string) (*LoadedProfile, error) {
	loaded, err := LoadProfileFromPath(exePath)
	if err != nil {
		return nil, err
	}
	if !loaded.Bound {
		return nil, domain.ErrOverlayNotFound
	}
	if _, err := domain.ValidateClientOverlayProfile(loaded.Profile); err != nil {
		return nil, err
	}
	return loaded, nil
}

func EffectiveProfile(base domain.ClientOverlayProfile, overrideHost string, overridePort int) (domain.ClientOverlayProfile, error) {
	eff := base
	if trimmed := strings.TrimSpace(overrideHost); trimmed != "" {
		eff.ServerHost = trimmed
	}
	if overridePort < 0 || overridePort > 65535 {
		return domain.ClientOverlayProfile{}, fmt.Errorf("网关端口必须在 1–65535 之间（当前值：%d）", overridePort)
	}
	if overridePort > 0 {
		eff.Port = overridePort
	}
	return domain.ValidateClientOverlayProfile(eff)
}

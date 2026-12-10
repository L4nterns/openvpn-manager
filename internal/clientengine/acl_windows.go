//go:build windows

package clientengine

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"

	"ovpn-manager/internal/infra"
)

type windowsACLMode uint8

const (
	windowsACLSharedRX  windowsACLMode = iota // Administrators:F, SYSTEM:F, Users:RX
	windowsACLAdminOnly                       // Administrators:F, SYSTEM:F
)

func isDefaultWindowsCmdRunner(runCmd func(context.Context, string, ...string) ([]byte, int, error)) bool {
	if runCmd == nil {
		return false
	}
	return reflect.ValueOf(runCmd).Pointer() == reflect.ValueOf(runWindowsCommand).Pointer()
}

func ensureWindowsAdminOwner(
	target string,
	ensureFn func(string) error,
	runCmd func(context.Context, string, ...string) ([]byte, int, error),
) error {
	if ensureFn != nil {
		return ensureFn(target)
	}
	if runCmd == nil || isDefaultWindowsCmdRunner(runCmd) {
		return EnsureAdminOwnershipWindows(target)
	}
	return nil
}

// lockWindowsPathACL verifies/repairs admin ownership BEFORE locking target's DACL.
// In production (default command runner), it writes a brand-new PROTECTED_DACL_SECURITY_INFORMATION
// via native Win32 SetSecurityInfo (wiping any stray explicit ACEs such as Everyone:F).
// When a mock runCmd is injected in unit tests, it dispatches through System32 icacls.exe.
func lockWindowsPathACL(
	ctx context.Context,
	target string,
	isDir bool,
	mode windowsACLMode,
	ensureOwner func(string) error,
	runCmd func(context.Context, string, ...string) ([]byte, int, error),
	errPrefix string,
) error {
	if ensureOwner != nil {
		if err := ensureOwner(target); err != nil {
			return err
		}
	}
	if runCmd == nil {
		return fmt.Errorf("%s: 命令执行器未初始化", errPrefix)
	}
	if isDefaultWindowsCmdRunner(runCmd) {
		var err error
		switch {
		case isDir && mode == windowsACLSharedRX:
			err = infra.LockRuntimeDirDirect(target)
		case !isDir && mode == windowsACLSharedRX:
			err = infra.LockRuntimeFileDirect(target)
		case isDir:
			err = infra.LockPrivateDirDirect(target)
		default:
			err = infra.LockPrivateFileDirect(target)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", errPrefix, err)
		}
		return nil
	}
	icaclsExe := resolveSystem32Exe("icacls.exe")
	args := []string{target, "/L", "/inheritance:r", "/grant:r"}
	if isDir {
		args = append(args, "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F")
		if mode == windowsACLSharedRX {
			args = append(args, "*S-1-5-32-545:(OI)(CI)RX")
		}
	} else {
		args = append(args, "*S-1-5-32-544:F", "*S-1-5-18:F")
		if mode == windowsACLSharedRX {
			args = append(args, "*S-1-5-32-545:RX")
		}
	}
	out, code, err := runCmd(ctx, icaclsExe, args...)
	if err != nil || code != 0 {
		return fmt.Errorf("%s (exit=%d): %s", errPrefix, code, formatClientWinCmdErr(out, code, err))
	}
	return nil
}

// lockWindowsEnterpriseParentACL locks the EnterpriseVPN brand parent directory (when childDir sits
// directly under EnterpriseVPN) with the shared Admins:F / SYSTEM:F / Users:RX policy.
func lockWindowsEnterpriseParentACL(
	ctx context.Context,
	childDir string,
	ensureOwner func(string) error,
	runCmd func(context.Context, string, ...string) ([]byte, int, error),
) error {
	parent := filepath.Dir(childDir)
	if !strings.EqualFold(filepath.Base(parent), "EnterpriseVPN") {
		return nil
	}
	return lockWindowsPathACL(ctx, parent, true, windowsACLSharedRX, ensureOwner, runCmd, "锁定 EnterpriseVPN 根目录 ACL 失败")
}

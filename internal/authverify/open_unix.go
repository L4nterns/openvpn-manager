//go:build linux || darwin

package authverify

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"ovpn-manager/internal/infra"
)

func openFileNoFollow(path string) (*os.File, error) {
	if err := infra.CheckNotReparsePoint(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		if err != nil {
			return nil, err
		}
		return nil, errIrregularFile
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st == nil || st.Nlink > 1 {
		_ = f.Close()
		return nil, errIrregularFile
	}
	return f, nil
}

func openFileWriteNoFollow(path string, _ os.FileMode) (*os.File, error) {
	if err := infra.CheckNotReparsePoint(path); err != nil {
		return nil, err
	}
	var (
		fd  int
		err error
	)
	for {
		fd, err = unix.Open(path, unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		if err != nil {
			return nil, err
		}
		return nil, errIrregularFile
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st == nil || st.Nlink > 1 {
		_ = f.Close()
		return nil, errIrregularFile
	}
	if err := f.Truncate(0); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func defaultSpawnEvict(selfExe, dataDir, openvpnDir, username, controlFile, excludeRealAddr string) error {
	args := []string{
		EvictSubcommand,
		"--data-dir", dataDir,
		"--user", username,
		"--control-file", controlFile,
	}
	if strings.TrimSpace(openvpnDir) != "" {
		args = append(args, "--openvpn-dir", strings.TrimSpace(openvpnDir))
	}
	if strings.TrimSpace(excludeRealAddr) != "" {
		args = append(args, "--exclude-real-addr", strings.TrimSpace(excludeRealAddr))
	}
	cmd := exec.Command(selfExe, args...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}
	return cmd.Start()
}

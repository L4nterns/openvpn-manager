//go:build linux || darwin

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func attachParentConsoleIfNeeded() {}

// readSecretLineFromStdin reads a single password line from r; when r is an interactive TTY,
// disables terminal ECHO with a SIGINT/SIGTERM restore guard so passwords never echo or leave
// the terminal broken on Ctrl+C.
func readSecretLineFromStdin(r io.Reader, echoOut io.Writer) (string, error) {
	f, ok := r.(*os.File)
	if !ok {
		return readSingleLineFromStdin(r)
	}
	fd := int(f.Fd())
	oldState, err := unix.IoctlGetTermios(fd, ioctlReadTermios)
	if err != nil {
		return readSingleLineFromStdin(r)
	}
	var restoreOnce sync.Once
	restore := func() {
		restoreOnce.Do(func() {
			_ = unix.IoctlSetTermios(fd, ioctlWriteTermios, oldState)
			if echoOut != nil {
				fmt.Fprintln(echoOut)
			}
		})
	}
	sigCh := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		select {
		case <-sigCh:
			restore()
			os.Exit(130)
		case <-done:
		}
	}()

	newState := *oldState
	newState.Lflag &^= unix.ECHO
	newState.Lflag |= unix.ICANON | unix.ISIG
	newState.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(fd, ioctlWriteTermios, &newState); err != nil {
		signal.Stop(sigCh)
		close(done)
		return "", fmt.Errorf("关闭终端密码回显失败: %w", err)
	}
	defer func() {
		signal.Stop(sigCh)
		close(done)
		restore()
	}()
	return readSingleLineFromStdin(r)
}

func waitForProcessExit(pid int, timeout time.Duration) {
	if pid <= 0 || pid == os.Getpid() || timeout <= 0 {
		return
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

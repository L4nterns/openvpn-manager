//go:build linux || darwin

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

func attachParentConsoleIfNeeded(_ []string) {}

// readPasswordLine disables Unix terminal ECHO via termios when stdin is a TTY,
// and installs a SIGINT/SIGTERM guard so Ctrl+C always restores terminal echo cleanly.
func readPasswordLine(stdin io.Reader, stdout io.Writer, fallback *bufio.Reader) (string, error) {
	f, ok := stdin.(*os.File)
	if !ok {
		return readLineTrimmed(fallback)
	}
	fd := int(f.Fd())
	oldState, err := unix.IoctlGetTermios(fd, ioctlReadTermios)
	if err != nil {
		// Stdin is not a TTY (pipe/file), read directly.
		return readLineTrimmed(fallback)
	}
	var restoreOnce sync.Once
	restore := func() {
		restoreOnce.Do(func() {
			_ = unix.IoctlSetTermios(fd, ioctlWriteTermios, oldState)
			fmt.Fprintln(stdout)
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
	return readLineTrimmed(fallback)
}

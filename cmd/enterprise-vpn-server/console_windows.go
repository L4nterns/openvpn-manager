//go:build windows

package main

import (
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

var (
	modKernel32       = windows.NewLazySystemDLL("kernel32.dll")
	procAttachConsole = modKernel32.NewProc("AttachConsole")
)

const attachParentProcess = uintptr(^uint32(0))

func hasValidStdHandle(handleID uint32) bool {
	h, err := windows.GetStdHandle(handleID)
	if err != nil || h == 0 || h == windows.InvalidHandle {
		return false
	}
	ft, err := windows.GetFileType(h)
	return err == nil && ft != windows.FILE_TYPE_UNKNOWN
}

// attachParentConsoleIfNeeded binds CONIN$/CONOUT$/CONERR$ when a -H=windowsgui binary runs in an interactive terminal
// while leaving redirected pipes/files untouched and avoiding any console allocation in GUI double-click mode.
func attachParentConsoleIfNeeded() {
	stdoutOK := hasValidStdHandle(windows.STD_OUTPUT_HANDLE)
	stderrOK := hasValidStdHandle(windows.STD_ERROR_HANDLE)
	stdinOK := hasValidStdHandle(windows.STD_INPUT_HANDLE)
	if stdoutOK && stderrOK && stdinOK {
		return
	}
	r1, _, _ := procAttachConsole.Call(attachParentProcess)
	if r1 == 0 {
		return
	}
	if !stdoutOK {
		if out, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stdout = out
		}
	}
	if !stderrOK {
		if errOut, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stderr = errOut
		}
	}
	if !stdinOK {
		if in, err := os.OpenFile("CONIN$", os.O_RDONLY, 0); err == nil {
			os.Stdin = in
		}
	}
}

// readSecretLineFromStdin reads a single password line from r; when r is an interactive Windows
// console, disables ENABLE_ECHO_INPUT with a Ctrl+C restore guard.
func readSecretLineFromStdin(r io.Reader, echoOut io.Writer) (string, error) {
	f, ok := r.(*os.File)
	if !ok {
		return readSingleLineFromStdin(r)
	}
	h := windows.Handle(f.Fd())
	var oldMode uint32
	if err := windows.GetConsoleMode(h, &oldMode); err != nil {
		return readSingleLineFromStdin(r)
	}
	var restoreOnce sync.Once
	restore := func() {
		restoreOnce.Do(func() {
			_ = windows.SetConsoleMode(h, oldMode)
			if echoOut != nil {
				fmt.Fprintln(echoOut)
			}
		})
	}
	sigCh := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case <-sigCh:
			restore()
			os.Exit(130)
		case <-done:
		}
	}()

	newMode := (oldMode &^ windows.ENABLE_ECHO_INPUT) | windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT
	if err := windows.SetConsoleMode(h, newMode); err != nil {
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
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	ms := timeout.Milliseconds()
	if ms <= 0 {
		ms = 1
	}
	if ms > 0x7fffffff {
		ms = 0x7fffffff
	}
	_, _ = windows.WaitForSingleObject(h, uint32(ms))
}

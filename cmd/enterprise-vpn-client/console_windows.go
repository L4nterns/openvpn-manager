//go:build windows

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/windows"
)

const attachParentProcess = ^uint32(0)

var (
	modKernel32Console = windows.NewLazySystemDLL("kernel32.dll")
	procAttachConsole  = modKernel32Console.NewProc("AttachConsole")
)

func stdHandleUsable(h windows.Handle) bool {
	if h == 0 || h == windows.InvalidHandle {
		return false
	}
	ft, err := windows.GetFileType(h)
	return err == nil && ft != windows.FILE_TYPE_UNKNOWN
}

func shouldSkipClientConsoleAttach(args []string) bool {
	if len(args) == 0 {
		return true
	}
	if len(args) >= 2 && args[0] == "service" && args[1] == "run" {
		return true
	}
	first := args[0]
	return first == "--wait-exit-pid" || first == "-wait-exit-pid" ||
		strings.HasPrefix(first, "--wait-exit-pid=") || strings.HasPrefix(first, "-wait-exit-pid=")
}

// attachParentConsoleIfNeeded binds CONIN$/CONOUT$/CONERR$ when a -H=windowsgui binary
// is invoked from an interactive terminal with CLI subcommands, without overriding pipes.
func attachParentConsoleIfNeeded(args []string) {
	if shouldSkipClientConsoleAttach(args) {
		return
	}
	stdoutOK := stdHandleUsable(windows.Stdout)
	stderrOK := stdHandleUsable(windows.Stderr)
	stdinOK := stdHandleUsable(windows.Stdin)
	if stdoutOK && stderrOK && stdinOK {
		return
	}

	r1, _, _ := procAttachConsole.Call(uintptr(attachParentProcess))
	if r1 == 0 {
		return
	}
	if !stdoutOK {
		if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stdout = f
		}
	}
	if !stderrOK {
		if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stderr = f
		}
	}
	if !stdinOK {
		if f, err := os.OpenFile("CONIN$", os.O_RDONLY, 0); err == nil {
			os.Stdin = f
		}
	}
}

// readPasswordLine disables Windows console echo (ENABLE_ECHO_INPUT) when reading from an interactive console,
// and installs an interrupt handler so Ctrl+C always restores console echo before exiting.
func readPasswordLine(stdin io.Reader, stdout io.Writer, fallback *bufio.Reader) (string, error) {
	f, ok := stdin.(*os.File)
	if !ok {
		return readLineTrimmed(fallback)
	}
	h := windows.Handle(f.Fd())
	var oldMode uint32
	if err := windows.GetConsoleMode(h, &oldMode); err != nil {
		// Stdin is redirected (pipe/file), read directly without console ioctl.
		return readLineTrimmed(fallback)
	}
	var restoreOnce sync.Once
	restore := func() {
		restoreOnce.Do(func() {
			_ = windows.SetConsoleMode(h, oldMode)
			fmt.Fprintln(stdout)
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
	return readLineTrimmed(fallback)
}

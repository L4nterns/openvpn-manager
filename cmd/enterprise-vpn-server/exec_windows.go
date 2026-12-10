//go:build windows

package main

import (
	"context"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const hiddenCmdTimeout = 3 * time.Second

func runHiddenOutput(ctx context.Context, exePath string, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, hiddenCmdTimeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, exePath, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	return cmd.Output()
}

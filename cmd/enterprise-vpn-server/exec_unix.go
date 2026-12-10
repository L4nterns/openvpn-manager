//go:build linux || darwin

package main

import (
	"context"
	"os/exec"
	"time"
)

const hiddenCmdTimeout = 3 * time.Second

func runHiddenOutput(ctx context.Context, exePath string, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, hiddenCmdTimeout)
	defer cancel()

	return exec.CommandContext(runCtx, exePath, args...).Output()
}

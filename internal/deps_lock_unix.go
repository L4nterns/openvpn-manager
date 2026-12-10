//go:build tools && (linux || darwin)

package internal

import (
	_ "golang.org/x/sys/unix"
)

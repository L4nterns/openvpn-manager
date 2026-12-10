//go:build tools && windows

package internal

import (
	_ "github.com/jchv/go-webview2"
	_ "golang.org/x/sys/windows"
	_ "golang.org/x/sys/windows/registry"
	_ "golang.org/x/sys/windows/svc"
	_ "golang.org/x/sys/windows/svc/mgr"
)

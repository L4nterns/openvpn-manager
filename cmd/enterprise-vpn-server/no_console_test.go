package main

import (
	"context"
	"errors"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDetectOpenVPNVersionStringCache(t *testing.T) {
	openVPNVersionMu.Lock()
	origCache := openVPNVersionCache
	origRunner := openVPNVersionRunner
	openVPNVersionCache = map[string]openVPNVersionCacheEntry{}
	openVPNVersionMu.Unlock()

	t.Cleanup(func() {
		openVPNVersionMu.Lock()
		openVPNVersionCache = origCache
		openVPNVersionRunner = origRunner
		openVPNVersionMu.Unlock()
	})

	dir := t.TempDir()
	fakeExe := filepath.Join(dir, "openvpn.exe")
	if err := os.WriteFile(fakeExe, []byte("v1-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	calls := 0
	mockOut := "OpenVPN 2.7.0 x86_64-w64-mingw32 [SSL (OpenSSL)] [LZO]\r\n"
	var mockErr error
	openVPNVersionMu.Lock()
	openVPNVersionRunner = func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		calls++
		return []byte(mockOut), mockErr
	}
	openVPNVersionMu.Unlock()

	if got := detectOpenVPNVersionStringContext(context.Background(), fakeExe); got != "OpenVPN 2.7.0" {
		t.Fatalf("first probe got %q, want OpenVPN 2.7.0", got)
	}
	if calls != 1 {
		t.Fatalf("expected 1 subprocess call, got %d", calls)
	}

	if got := detectOpenVPNVersionStringContext(context.Background(), fakeExe); got != "OpenVPN 2.7.0" {
		t.Fatalf("cached probe got %q, want OpenVPN 2.7.0", got)
	}
	if calls != 1 {
		t.Fatalf("expected cache hit without new subprocess, got %d calls", calls)
	}

	// Updating binary size and mtime must invalidate cache and re-probe once.
	mockOut = "OpenVPN 2.7.1 x86_64-w64-mingw32 [SSL (OpenSSL)]\n"
	if err := os.WriteFile(fakeExe, []byte("updated-binary-payload"), 0o755); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(fakeExe, future, future); err != nil {
		t.Fatal(err)
	}

	if got := detectOpenVPNVersionStringContext(context.Background(), fakeExe); got != "OpenVPN 2.7.1" {
		t.Fatalf("updated probe got %q, want OpenVPN 2.7.1", got)
	}
	if calls != 2 {
		t.Fatalf("expected 2 subprocess calls after file change, got %d", calls)
	}

	if got := detectOpenVPNVersionStringContext(context.Background(), fakeExe); got != "OpenVPN 2.7.1" {
		t.Fatalf("second cached probe got %q, want OpenVPN 2.7.1", got)
	}
	if calls != 2 {
		t.Fatalf("expected cache hit after update, got %d calls", calls)
	}

	// Empty or missing path must not invoke subprocess.
	if got := detectOpenVPNVersionStringContext(context.Background(), ""); got != "" {
		t.Fatalf("empty path got %q, want empty", got)
	}
	if got := detectOpenVPNVersionStringContext(context.Background(), filepath.Join(dir, "missing.exe")); got != "" {
		t.Fatalf("missing path got %q, want empty", got)
	}
	if calls != 2 {
		t.Fatalf("expected no subprocess call for missing path, got %d", calls)
	}

	// Transient failure must not poison the cache.
	retryExe := filepath.Join(dir, "openvpn-retry.exe")
	if err := os.WriteFile(retryExe, []byte("retry-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	mockOut = ""
	mockErr = errors.New("temporary failure")
	if got := detectOpenVPNVersionStringContext(context.Background(), retryExe); got != "" {
		t.Fatalf("failed probe got %q, want empty", got)
	}
	mockOut = "OpenVPN 2.7.2 x86_64-w64-mingw32\n"
	mockErr = nil
	if got := detectOpenVPNVersionStringContext(context.Background(), retryExe); got != "OpenVPN 2.7.2" {
		t.Fatalf("retry probe got %q, want OpenVPN 2.7.2", got)
	}
	if calls != 4 {
		t.Fatalf("expected 4 total subprocess calls after transient retry, got %d", calls)
	}
	if got := detectOpenVPNVersionStringContext(context.Background(), retryExe); got != "OpenVPN 2.7.2" {
		t.Fatalf("cached retry probe got %q, want OpenVPN 2.7.2", got)
	}
	if calls != 4 {
		t.Fatalf("expected cache hit after recovery, got %d calls", calls)
	}
}

func TestRunHiddenOutputExecutesAndHonorsContext(t *testing.T) {
	var bin string
	var args []string
	var wantSubstr string
	if runtime.GOOS == "windows" {
		goExe := filepath.Join(os.Getenv("USERPROFILE"), "sdk", "go1.23.4", "bin", "go.exe")
		if _, err := os.Stat(goExe); err != nil {
			goExe = "go"
		}
		bin = goExe
		args = []string{"version"}
		wantSubstr = "go version"
	} else {
		bin = "/bin/sh"
		args = []string{"-c", "echo run-hidden-ok"}
		wantSubstr = "run-hidden-ok"
	}

	out, err := runHiddenOutput(context.Background(), bin, args...)
	if err != nil {
		t.Fatalf("runHiddenOutput(%s %v) failed: %v", bin, args, err)
	}
	if !strings.Contains(string(out), wantSubstr) {
		t.Fatalf("unexpected output: %q", string(out))
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := runHiddenOutput(canceled, bin, args...); err == nil {
		t.Fatal("expected canceled context to fail runHiddenOutput")
	}
}

func TestShouldAttachParentConsole(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{args: nil, want: false},
		{args: []string{}, want: false},
		{args: []string{"gui"}, want: false},
		{args: []string{"gui", "--data-dir", `C:\ovpn\data`}, want: false},
		{args: []string{"--data-dir", `C:\ovpn\data`}, want: false},
		{args: []string{"--openvpn-dir", `C:\ovpn\rt`}, want: false},
		{args: []string{"--data-dir=C:\\ovpn\\data", "--openvpn-dir=C:\\ovpn\\rt"}, want: false},
		{args: []string{"--debug"}, want: false},
		{args: []string{"--wait-exit-pid", "1234"}, want: false},
		{args: []string{"--wait-exit-pid=1234"}, want: false},
		{args: []string{"-wait-exit-pid", "1234"}, want: false},
		{args: []string{"-wait-exit-pid=1234"}, want: false},
		{args: []string{"--wait-exit-pid", "1234", "gui"}, want: false},
		{args: []string{"--wait-exit-pid", "1234", "gui", "--data-dir", `C:\ovpn\data`}, want: false},
		{args: []string{"--wait-exit-pid", "1234", "--data-dir", `C:\ovpn\data`}, want: false},
		{args: []string{"gui", "--wait-exit-pid", "1234"}, want: false},
		{args: []string{"--data-dir", `C:\ovpn\data`, "--wait-exit-pid", "1234"}, want: false},
		{args: []string{"--wait-exit-pid"}, want: false},
		{args: []string{"--capture-preview", `C:\tmp\shots`}, want: false},
		{args: []string{"auth-verify", `C:\tmp\cred.txt`}, want: false},
		{args: []string{"--data-dir", `C:\ovpn\data`, "--headless"}, want: true},
		{args: []string{"--wait-exit-pid", "1234", "--headless"}, want: true},
		{args: []string{"--wait-exit-pid", "1234", "web", "--listen", "127.0.0.1:9443"}, want: true},
		{args: []string{"web", "--listen", "127.0.0.1:9443"}, want: true},
		{args: []string{"--version"}, want: true},
		{args: []string{"version"}, want: true},
		{args: []string{"-v"}, want: true},
		{args: []string{"help"}, want: true},
		{args: []string{"verify-bundle"}, want: true},
		{args: []string{"--verify-bundle"}, want: true},
		{args: []string{"verify-client", "client.exe"}, want: true},
		{args: []string{"status", "--json"}, want: true},
		{args: []string{"pki", "init"}, want: true},
		{args: []string{"apply", "--port", "1194"}, want: true},
		{args: []string{"account", "list"}, want: true},
		{args: []string{"export", "--platform", "ovpn"}, want: true},
		{args: []string{"service", "status"}, want: true},
	}

	for _, tc := range cases {
		if got := shouldAttachParentConsole(tc.args); got != tc.want {
			t.Errorf("shouldAttachParentConsole(%v) = %v, want %v", tc.args, got, tc.want)
		}
	}
}

func isWindowsReachableGoFile(path string, src []byte) bool {
	base := filepath.Base(path)
	if !strings.HasSuffix(base, ".go") || strings.HasSuffix(base, "_test.go") {
		return false
	}
	for _, suffix := range []string{"_unix.go", "_linux.go"} {
		if strings.HasSuffix(base, suffix) {
			return false
		}
	}

	for _, line := range strings.Split(string(src), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "package ") {
			break
		}
		if constraint.IsGoBuild(trimmed) {
			expr, err := constraint.Parse(trimmed)
			if err != nil {
				continue
			}
			return expr.Eval(func(tag string) bool {
				return tag == "windows" || tag == "amd64" || tag == "gc"
			})
		}
	}
	return true
}

func isExecCommandCall(call *ast.CallExpr, execAlias string) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	ident, ok := sel.X.(*ast.Ident)
	if !ok || ident.Name != execAlias {
		return false
	}
	return sel.Sel.Name == "Command" || sel.Sel.Name == "CommandContext"
}

func inspectSysProcAttrLiteral(expr ast.Expr) (hasHideWindow bool, hasCreateNoWindow bool) {
	if unary, ok := expr.(*ast.UnaryExpr); ok && unary.Op == token.AND {
		expr = unary.X
	}
	lit, ok := expr.(*ast.CompositeLit)
	if !ok {
		return false, false
	}
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		switch key.Name {
		case "HideWindow":
			if v, ok := kv.Value.(*ast.Ident); ok && v.Name == "true" {
				hasHideWindow = true
			}
		case "CreationFlags":
			ast.Inspect(kv.Value, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && id.Name == "CREATE_NO_WINDOW" {
					hasCreateNoWindow = true
					return false
				}
				return true
			})
		}
	}
	return hasHideWindow, hasCreateNoWindow
}

func findCmdSysProcAttrInBody(body *ast.BlockStmt, cmdVar string) (hasHideWindow bool, hasCreateNoWindow bool) {
	if body == nil || cmdVar == "" {
		return false, false
	}
	ast.Inspect(body, func(n ast.Node) bool {
		if _, isLit := n.(*ast.FuncLit); isLit {
			return false
		}
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
			return true
		}
		sel, ok := assign.Lhs[0].(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "SysProcAttr" {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok || id.Name != cmdVar {
			return true
		}
		hw, cnw := inspectSysProcAttrLiteral(assign.Rhs[0])
		hasHideWindow = hasHideWindow || hw
		hasCreateNoWindow = hasCreateNoWindow || cnw
		return true
	})
	return hasHideWindow, hasCreateNoWindow
}

func TestWindowsSubprocessesEnforceCreateNoWindow(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}

	// Browser fallback starts a visible GUI app (Edge/Chrome), so it sets CREATE_NO_WINDOW without HideWindow.
	guiBrowserFiles := map[string]bool{
		"internal/serverui/host_windows.go": true,
	}

	fset := token.NewFileSet()
	totalExecCalls := 0

	for _, rootDir := range []string{"cmd", "internal"} {
		absDir := filepath.Join(repoRoot, rootDir)
		err := filepath.WalkDir(absDir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if d.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if !isWindowsReachableGoFile(path, src) {
				return nil
			}

			fileAST, err := parser.ParseFile(fset, path, src, 0)
			if err != nil {
				t.Fatalf("parse %s failed: %v", path, err)
			}

			execAlias := ""
			for _, imp := range fileAST.Imports {
				impPath, _ := strconv.Unquote(imp.Path.Value)
				if impPath == "os/exec" {
					if imp.Name != nil {
						execAlias = imp.Name.Name
					} else {
						execAlias = "exec"
					}
					break
				}
			}
			if execAlias == "" {
				return nil
			}

			relPath, err := filepath.Rel(repoRoot, path)
			if err != nil {
				relPath = path
			}
			relSlash := filepath.ToSlash(relPath)

			var checkBody func(body *ast.BlockStmt)
			checkBody = func(body *ast.BlockStmt) {
				if body == nil {
					return
				}
				assignedCalls := map[*ast.CallExpr]string{}
				ast.Inspect(body, func(n ast.Node) bool {
					switch node := n.(type) {
					case *ast.FuncLit:
						checkBody(node.Body)
						return false
					case *ast.AssignStmt:
						if len(node.Lhs) == 1 && len(node.Rhs) == 1 {
							if call, ok := node.Rhs[0].(*ast.CallExpr); ok && isExecCommandCall(call, execAlias) {
								if lhsID, ok := node.Lhs[0].(*ast.Ident); ok {
									assignedCalls[call] = lhsID.Name
								}
							}
						}
					}
					return true
				})

				ast.Inspect(body, func(n ast.Node) bool {
					if _, isLit := n.(*ast.FuncLit); isLit {
						return false
					}
					call, ok := n.(*ast.CallExpr)
					if !ok || !isExecCommandCall(call, execAlias) {
						return true
					}
					totalExecCalls++
					pos := fset.Position(call.Pos())
					cmdVar := assignedCalls[call]
					if cmdVar == "" {
						t.Errorf("%s:%d: bare exec.Command call without SysProcAttr{CREATE_NO_WINDOW}", relSlash, pos.Line)
						return true
					}
					hasHW, hasCNW := findCmdSysProcAttrInBody(body, cmdVar)
					if !hasCNW {
						t.Errorf("%s:%d: %s missing SysProcAttr CreationFlags with CREATE_NO_WINDOW", relSlash, pos.Line, cmdVar)
					}
					if !guiBrowserFiles[relSlash] && !hasHW {
						t.Errorf("%s:%d: console subprocess %s missing SysProcAttr HideWindow: true", relSlash, pos.Line, cmdVar)
					}
					return true
				})
			}

			for _, decl := range fileAST.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					checkBody(d.Body)
				case *ast.GenDecl:
					ast.Inspect(d, func(n ast.Node) bool {
						if lit, ok := n.(*ast.FuncLit); ok {
							checkBody(lit.Body)
							return false
						}
						if call, ok := n.(*ast.CallExpr); ok && isExecCommandCall(call, execAlias) {
							totalExecCalls++
							pos := fset.Position(call.Pos())
							t.Errorf("%s:%d: package-level bare exec.Command call", relSlash, pos.Line)
						}
						return true
					})
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	if totalExecCalls < 4 {
		t.Fatalf("expected to scan at least 4 Windows exec.Command calls across repo, got %d", totalExecCalls)
	}
}

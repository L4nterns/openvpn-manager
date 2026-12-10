package infra

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// CheckNotReparsePoint rejects symlinks and NTFS reparse points at path or any existing parent directory.
func CheckNotReparsePoint(path string) error {
	if strings.TrimSpace(path) == "" {
		return &EnvironmentError{Message: "路径不能为空。"}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("解析路径失败 %s：%v", path, err), Cause: err}
	}

	cur := abs
	for {
		reparse, err := IsReparsePoint(cur)
		if err != nil {
			return &EnvironmentError{Message: fmt.Sprintf("检查路径属性失败 %s：%v", cur, err), Cause: err}
		}
		if reparse {
			return &EnvironmentError{
				Message: fmt.Sprintf("路径 %s 包含符号链接或重解析点，已拒绝访问。", cur),
				Cause:   ErrReparsePoint,
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

// TreeHasReparsePoint scans a directory tree without following symlinks or reparse points.
func TreeHasReparsePoint(root string) (bool, error) {
	if strings.TrimSpace(root) == "" {
		return false, nil
	}
	reparse, err := IsReparsePoint(root)
	if err != nil || reparse {
		return reparse, err
	}
	info, err := os.Lstat(root)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if !info.IsDir() {
		return false, nil
	}

	found := false
	stack := []string{root}
	for len(stack) > 0 {
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		entries, err := os.ReadDir(dir)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) || errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return false, err
		}
		for _, entry := range entries {
			full := filepath.Join(dir, entry.Name())
			rp, err := IsReparsePoint(full)
			if err != nil {
				return false, err
			}
			if rp {
				found = true
				return true, nil
			}
			if entry.IsDir() {
				stack = append(stack, full)
			}
		}
	}
	return found, nil
}

// EnsureSafeDir creates dir if absent and verifies no reparse points or non-directory targets exist.
// It intentionally does NOT mutate permissions or reject ownership of arbitrary pre-existing directories
// (such as /tmp or user-chosen export destinations). Use EnsureManagedServerDir for managed server roots.
func EnsureSafeDir(dir string) (string, error) {
	if err := CheckNotReparsePoint(dir); err != nil {
		return "", err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return "", &EnvironmentError{Message: fmt.Sprintf("创建目录失败 %s：%v", abs, err), Cause: err}
	}
	if err := CheckNotReparsePoint(abs); err != nil {
		return "", err
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return "", &EnvironmentError{Message: fmt.Sprintf("检查目录失败 %s：%v", abs, err), Cause: err}
	}
	if !info.IsDir() {
		return "", &EnvironmentError{Message: fmt.Sprintf("目标路径不是目录：%s", abs)}
	}
	return abs, nil
}

// EnsureManagedServerDir creates and verifies a managed server directory (DataDir, ConfigDir,
// LogDir, PKIDir, CCDDir, runtime bin dir). On Unix when running as root, it enforces uid 0
// ownership and removes group/world write bits via O_NOFOLLOW+Fchmod (never touching sticky dirs).
// On Windows when elevated (outside user-profile dirs), it enforces EnsureTrustedWindowsSystemDir
// so pre-created non-admin subdirectories are never adopted in-place.
func EnsureManagedServerDir(dir string) (string, error) {
	return ensureManagedServerDirPlatform(dir)
}

// AtomicWriteBytes writes data to a sibling temp file, runs optional ACL hook, and replaces dst atomically.
func AtomicWriteBytes(dst string, data []byte, mode os.FileMode, preReplaceHook func(tmpPath string) error) error {
	if err := CheckNotReparsePoint(dst); err != nil {
		return err
	}
	absDst, err := filepath.Abs(dst)
	if err != nil {
		return err
	}
	parent, err := EnsureSafeDir(filepath.Dir(absDst))
	if err != nil {
		return err
	}
	if info, statErr := os.Lstat(absDst); statErr == nil && !info.Mode().IsRegular() {
		return &EnvironmentError{Message: fmt.Sprintf("目标路径不是常规文件：%s", absDst)}
	}

	tmp, err := CreateTempProtectedFile(parent, ".ovpn-", preReplaceHook != nil)
	if err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("创建临时文件失败 %s：%v", parent, err), Cause: err}
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	createdInfo, err := tmp.Stat()
	if err != nil {
		_ = tmp.Close()
		return &EnvironmentError{Message: fmt.Sprintf("读取临时文件属性失败 %s：%v", tmpPath, err), Cause: err}
	}
	if err := tmp.Close(); err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("关闭临时文件失败 %s：%v", tmpPath, err), Cause: err}
	}

	// Tighten permissions/ACL on the EMPTY temp file FIRST so sensitive bytes never hit disk
	// under an inherited/permissive DACL.
	if mode != 0 && mode.Perm()&0o200 != 0 {
		_ = os.Chmod(tmpPath, mode)
	}
	if preReplaceHook != nil {
		if err := preReplaceHook(tmpPath); err != nil {
			return err
		}
	}

	wf, err := openFileWriteNoFollow(tmpPath)
	if err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("重新打开临时文件失败 %s：%v", tmpPath, err), Cause: err}
	}
	wfInfo, err := wf.Stat()
	if err != nil || !wfInfo.Mode().IsRegular() || !os.SameFile(createdInfo, wfInfo) {
		_ = wf.Close()
		return &EnvironmentError{
			Message: fmt.Sprintf("临时文件在收紧权限期间发生异常变更：%s", tmpPath),
			Cause:   ErrReparsePoint,
		}
	}
	if _, err := wf.Write(data); err != nil {
		_ = wf.Close()
		return &EnvironmentError{Message: fmt.Sprintf("写入临时文件失败 %s：%v", tmpPath, err), Cause: err}
	}
	if err := wf.Sync(); err != nil {
		_ = wf.Close()
		return &EnvironmentError{Message: fmt.Sprintf("落盘临时文件失败 %s：%v", tmpPath, err), Cause: err}
	}
	if err := wf.Close(); err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("关闭临时文件失败 %s：%v", tmpPath, err), Cause: err}
	}
	if mode != 0 && preReplaceHook == nil && mode.Perm()&0o200 == 0 {
		_ = os.Chmod(tmpPath, mode)
	}
	if err := atomicReplaceFile(tmpPath, absDst); err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("原子替换文件失败 %s：%v", absDst, err), Cause: err}
	}
	cleanup = false
	return nil
}

func AtomicWriteText(dst, content string, mode os.FileMode, preReplaceHook func(tmpPath string) error) error {
	return AtomicWriteBytes(dst, []byte(content), mode, preReplaceHook)
}

func openRegularFileVerified(path string) (*os.File, os.FileInfo, error) {
	if err := CheckNotReparsePoint(path); err != nil {
		return nil, nil, err
	}
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !linfo.Mode().IsRegular() {
		return nil, nil, &EnvironmentError{Message: fmt.Sprintf("路径不是常规文件：%s", path)}
	}
	f, err := openFileNoFollow(path)
	if err != nil {
		return nil, nil, err
	}
	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		_ = f.Close()
		return nil, nil, &EnvironmentError{
			Message: fmt.Sprintf("路径在打开期间发生异常变更或指向非常规文件：%s", path),
			Cause:   ErrReparsePoint,
		}
	}
	return f, finfo, nil
}

func ReadRegularFile(path string, maxBytes int64) ([]byte, error) {
	f, _, err := openRegularFileVerified(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if maxBytes > 0 {
		data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > maxBytes {
			return nil, &EnvironmentError{Message: fmt.Sprintf("文件超过大小上限：%s", path), Cause: ErrFileTooLarge}
		}
		return data, nil
	}
	return io.ReadAll(f)
}

func AtomicCopyFile(src, dst string, mode os.FileMode, preReplaceHook func(tmpPath string) error) error {
	data, err := ReadRegularFile(src, 0)
	if err != nil {
		return &EnvironmentError{Message: fmt.Sprintf("读取源文件失败 %s：%v", src, err), Cause: err}
	}
	return AtomicWriteBytes(dst, data, mode, preReplaceHook)
}

func SHA256File(path string) (string, error) {
	f, _, err := openRegularFileVerified(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// BackupPath snapshots a file or directory into backupDir/<label>-<timestamp>-<rand>.
func BackupPath(src, backupDir, label string, lockBackupDir func(string) error) (string, error) {
	if err := CheckNotReparsePoint(src); err != nil {
		return "", err
	}
	resolvedBackup, err := EnsureSafeDir(backupDir)
	if err != nil {
		return "", err
	}
	if lockBackupDir != nil {
		if err := lockBackupDir(resolvedBackup); err != nil {
			return "", err
		}
	}

	info, err := os.Lstat(src)
	if err != nil {
		return "", &EnvironmentError{Message: fmt.Sprintf("备份源不存在 %s：%v", src, err), Cause: err}
	}

	suffix, err := randomHex(3)
	if err != nil {
		return "", err
	}
	stamp := time.Now().Format("20060102-150405")
	safeLabel := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '_'
	}, label)
	if safeLabel == "" {
		safeLabel = "backup"
	}
	target := filepath.Join(resolvedBackup, fmt.Sprintf("%s-%s-%s", safeLabel, stamp, suffix))

	if info.Mode().IsRegular() {
		if err := AtomicCopyFile(src, target, 0o600, nil); err != nil {
			return "", err
		}
		return target, nil
	}
	if !info.IsDir() {
		return "", &EnvironmentError{Message: fmt.Sprintf("不支持备份非常规路径：%s", src)}
	}

	if _, err := EnsureSafeDir(target); err != nil {
		return "", err
	}
	success := false
	defer func() {
		if !success {
			_ = os.RemoveAll(target)
		}
	}()
	entries, err := os.ReadDir(src)
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		srcChild := filepath.Join(src, entry.Name())
		rp, err := IsReparsePoint(srcChild)
		if err != nil {
			return "", err
		}
		if rp {
			return "", &EnvironmentError{Message: fmt.Sprintf("备份源包含符号链接：%s", srcChild), Cause: ErrReparsePoint}
		}
		if entry.Type().IsRegular() {
			if err := AtomicCopyFile(srcChild, filepath.Join(target, entry.Name()), 0o600, nil); err != nil {
				return "", err
			}
		}
	}
	success = true
	return target, nil
}

// TailTextLines returns up to maxLines trailing lines from a regular file bounded by maxBytes.
func TailTextLines(path string, maxLines int, maxBytes int64) ([]string, error) {
	if maxLines <= 0 {
		maxLines = 200
	}
	if maxBytes <= 0 {
		maxBytes = 256 * 1024
	}
	f, finfo, err := openRegularFileVerified(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return []string{}, nil
		}
		return nil, err
	}
	defer f.Close()

	size := finfo.Size()
	start := int64(0)
	if size > maxBytes {
		start = size - maxBytes
	}
	if start > 0 {
		if _, err := f.Seek(start, io.SeekStart); err != nil {
			return nil, err
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, err
	}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if start > 0 {
		if nl := strings.IndexByte(text, '\n'); nl >= 0 {
			text = text[nl+1:]
		}
	}
	text = strings.TrimRight(text, "\n")
	if text == "" {
		return []string{}, nil
	}
	lines := strings.Split(text, "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return lines, nil
}

const DefaultMaxLogFileBytes int64 = 20 * 1024 * 1024

// RotateLogFileIfNeeded rotates path to path+".1" once its size exceeds maxBytes (default 20 MiB).
// When copyTruncate is false, an in-place rename is tried first (falling back to copy-truncate if busy).
// When copyTruncate is true, the trailing maxBytes are streamed to path+".1" and path is truncated in place
// so an already-running process with an open O_APPEND descriptor keeps logging cleanly.
func RotateLogFileIfNeeded(path string, maxBytes int64, copyTruncate bool, aclHook func(string) error) (bool, error) {
	if strings.TrimSpace(path) == "" {
		return false, nil
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxLogFileBytes
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return false, err
	}
	backupPath := absPath + ".1"
	if err := CheckNotReparsePoint(absPath); err != nil {
		return false, err
	}
	if err := CheckNotReparsePoint(backupPath); err != nil {
		return false, err
	}

	linfo, err := os.Lstat(absPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if !linfo.Mode().IsRegular() || linfo.Size() <= maxBytes {
		return false, nil
	}

	if !copyTruncate {
		if binfo, berr := os.Lstat(backupPath); berr == nil {
			if !binfo.Mode().IsRegular() {
				return false, &EnvironmentError{Message: fmt.Sprintf("日志轮转备份路径不是常规文件：%s", backupPath)}
			}
		}
		if err := atomicReplaceFile(absPath, backupPath); err != nil {
			return false, &EnvironmentError{Message: fmt.Sprintf("轮转日志文件失败 %s：%v", absPath, err), Cause: err}
		}
		if aclHook != nil {
			if hookErr := aclHook(backupPath); hookErr != nil {
				return true, hookErr
			}
		}
		return true, nil
	}

	src, srcInfo, err := openRegularFileVerified(absPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if srcInfo.Size() <= maxBytes {
		_ = src.Close()
		return false, nil
	}

	parent := filepath.Dir(absPath)
	tmp, err := CreateTempProtectedFile(parent, ".ovpn-logrot-", true)
	if err != nil {
		_ = src.Close()
		return false, &EnvironmentError{Message: fmt.Sprintf("创建日志轮转临时文件失败 %s：%v", parent, err), Cause: err}
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	createdInfo, err := tmp.Stat()
	if err != nil {
		_ = tmp.Close()
		_ = src.Close()
		return false, err
	}

	// Tighten permissions/ACL on the EMPTY rotated temp file BEFORE copying any log bytes.
	if aclHook != nil {
		if err := tmp.Close(); err != nil {
			_ = src.Close()
			return false, err
		}
		_ = os.Chmod(tmpPath, 0o600)
		if err := aclHook(tmpPath); err != nil {
			_ = src.Close()
			return false, err
		}
		wf, err := openFileWriteNoFollow(tmpPath)
		if err != nil {
			_ = src.Close()
			return false, err
		}
		wfInfo, err := wf.Stat()
		if err != nil || !wfInfo.Mode().IsRegular() || !os.SameFile(createdInfo, wfInfo) {
			_ = wf.Close()
			_ = src.Close()
			return false, &EnvironmentError{
				Message: fmt.Sprintf("日志轮转临时文件在收紧权限期间发生异常变更：%s", tmpPath),
				Cause:   ErrReparsePoint,
			}
		}
		tmp = wf
	}

	if srcInfo.Size() > maxBytes {
		if _, err := src.Seek(srcInfo.Size()-maxBytes, io.SeekStart); err != nil {
			_ = tmp.Close()
			_ = src.Close()
			return false, err
		}
	}
	buf := make([]byte, 32*1024)
	if _, err := io.CopyBuffer(tmp, io.LimitReader(src, maxBytes), buf); err != nil {
		_ = tmp.Close()
		_ = src.Close()
		return false, err
	}
	_ = src.Close()

	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if aclHook == nil {
		_ = os.Chmod(tmpPath, 0o600)
	}
	if err := atomicReplaceFile(tmpPath, backupPath); err != nil {
		return false, &EnvironmentError{Message: fmt.Sprintf("写入日志轮转备份失败 %s：%v", backupPath, err), Cause: err}
	}
	cleanupTmp = false

	dst, err := openFileWriteNoFollow(absPath)
	if err != nil {
		return true, err
	}
	defer dst.Close()
	dstInfo, err := dst.Stat()
	if err != nil || !dstInfo.Mode().IsRegular() || !os.SameFile(srcInfo, dstInfo) {
		return true, &EnvironmentError{
			Message: fmt.Sprintf("日志文件在轮转期间发生异常变更：%s", absPath),
			Cause:   ErrReparsePoint,
		}
	}
	if err := dst.Truncate(0); err != nil {
		return true, err
	}
	return true, nil
}

// ReadLogSince reads bytes appended after offset, resetting to 0 if the file was truncated or rotated.
func ReadLogSince(path string, offset, maxBytes int64) (string, int64, error) {
	if maxBytes <= 0 {
		maxBytes = 128 * 1024
	}
	f, finfo, err := openRegularFileVerified(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", 0, nil
		}
		return "", offset, err
	}
	defer f.Close()

	size := finfo.Size()
	if offset < 0 || offset > size {
		offset = 0
	}
	if size == offset {
		return "", offset, nil
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return "", offset, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return "", offset, err
	}
	return strings.ReplaceAll(string(raw), "\r\n", "\n"), offset + int64(len(raw)), nil
}

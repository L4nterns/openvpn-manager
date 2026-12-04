from __future__ import annotations

import hashlib
import os
import secrets
import shutil
import stat
import time
from collections.abc import Callable
from pathlib import Path

from ovpn_manager.domain.errors import EnvironmentCheckError

_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_O_BINARY = getattr(os, "O_BINARY", 0)


def is_reparse_point(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except (FileNotFoundError, PermissionError):
        return False
    except OSError as exc:
        raise EnvironmentCheckError(f"无法检查路径安全属性 {path}：{exc}") from exc

    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_tag = getattr(st, "st_reparse_tag", 0)
    return bool(
        (file_attrs & _REPARSE_ATTR)
        or reparse_tag != 0
        or stat.S_ISLNK(st.st_mode)
    )


def check_not_reparse_point(path: Path) -> None:
    resolved_abs = Path(os.path.abspath(path))
    chain = [resolved_abs, *resolved_abs.parents]
    for candidate in chain:
        # 跳过盘符根目录（如 C:\）
        if candidate.parent == candidate:
            continue
        if is_reparse_point(candidate):
            raise EnvironmentCheckError(
                f"检测到不安全的符号链接或目录联接点（Reparse Point），已拒绝访问：{candidate}"
            )


def tree_has_reparse_point(root: Path, *, max_depth: int = 3) -> bool:
    resolved_abs = Path(os.path.abspath(root))
    for ancestor in (resolved_abs, *resolved_abs.parents):
        if ancestor.parent == ancestor:
            continue
        try:
            if is_reparse_point(ancestor):
                return True
        except EnvironmentCheckError:
            return True

    try:
        if not resolved_abs.exists():
            return False
    except OSError:
        return False

    def _scan_dir(current: Path, depth: int) -> bool:
        if depth > max_depth:
            return False
        try:
            with os.scandir(current) as it:
                for entry in it:
                    entry_path = Path(entry.path)
                    if is_reparse_point(entry_path):
                        return True
                    if entry.is_dir(follow_symlinks=False) and _scan_dir(entry_path, depth + 1):
                        return True
        except OSError:
            return False
        return False

    try:
        is_dir = resolved_abs.is_dir()
    except OSError:
        return False
    if is_dir:
        return _scan_dir(resolved_abs, 1)
    return False


def ensure_safe_dir(
    path: Path,
    *,
    pre_acl_hook: Callable[[Path], None] | None = None,
) -> Path:
    target = Path(os.path.abspath(path))
    check_not_reparse_point(target)
    os.makedirs(target, exist_ok=True)
    check_not_reparse_point(target)
    if pre_acl_hook is not None:
        pre_acl_hook(target)
    return target


def replace_with_retry(
    src: Path,
    dst: Path,
    *,
    attempts: int = 12,
    delay: float = 0.08,
) -> None:
    check_not_reparse_point(dst)
    for attempt in range(attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if attempt == attempts - 1:
                raise
            time.sleep(delay)


def _new_temp_path(dest: Path) -> Path:
    token = secrets.token_hex(6)
    return dest.parent / f".{dest.name}.{os.getpid()}.{token}.tmp"


def atomic_write_bytes(
    path: Path,
    data: bytes,
    *,
    pre_replace_hook: Callable[[Path], None] | None = None,
) -> None:
    dest = Path(os.path.abspath(path))
    ensure_safe_dir(dest.parent)
    check_not_reparse_point(dest)

    tmp_path = _new_temp_path(dest)
    fd: int | None = None
    try:
        fd = os.open(
            tmp_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY,
            0o600,
        )
        check_not_reparse_point(tmp_path)
        # 在临时文件仍为 0 字节时先施加目标 ACL，消除敏感内容落盘裸奔窗口
        if pre_replace_hook is not None:
            pre_replace_hook(tmp_path)

        with os.fdopen(fd, "wb") as f:
            fd = None
            if data:
                f.write(data)
            f.flush()
            os.fsync(f.fileno())

        replace_with_retry(tmp_path, dest)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if tmp_path.exists() or is_reparse_point(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass


def atomic_write_text(
    path: Path,
    text: str,
    *,
    encoding: str = "utf-8",
    pre_replace_hook: Callable[[Path], None] | None = None,
) -> None:
    atomic_write_bytes(
        path,
        text.encode(encoding),
        pre_replace_hook=pre_replace_hook,
    )


def atomic_copy_file(
    src: Path,
    dst: Path,
    *,
    pre_replace_hook: Callable[[Path], None] | None = None,
) -> None:
    source = Path(os.path.abspath(src))
    dest = Path(os.path.abspath(dst))
    check_not_reparse_point(source)
    ensure_safe_dir(dest.parent)
    check_not_reparse_point(dest)

    tmp_path = _new_temp_path(dest)
    fd: int | None = None
    try:
        fd = os.open(
            tmp_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY,
            0o600,
        )
        check_not_reparse_point(tmp_path)
        if pre_replace_hook is not None:
            pre_replace_hook(tmp_path)

        with os.fdopen(fd, "wb") as out_f:
            fd = None
            with open(source, "rb") as in_f:
                while True:
                    chunk = in_f.read(1 << 20)
                    if not chunk:
                        break
                    out_f.write(chunk)
            out_f.flush()
            os.fsync(out_f.fileno())

        replace_with_retry(tmp_path, dest)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if tmp_path.exists() or is_reparse_point(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass


def sha256_file(path: Path) -> str:
    target = Path(os.path.abspath(path))
    check_not_reparse_point(target)
    digest = hashlib.sha256()
    with open(target, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def copy_tree_no_reparse(src_dir: Path, dst_dir: Path) -> None:
    check_not_reparse_point(src_dir)
    ensure_safe_dir(dst_dir)
    with os.scandir(src_dir) as it:
        for entry in it:
            entry_path = Path(entry.path)
            if is_reparse_point(entry_path):
                raise EnvironmentCheckError(
                    f"备份或复制期间检测到不安全的重解析点：{entry_path}"
                )
            target = dst_dir / entry.name
            if entry.is_dir(follow_symlinks=False):
                copy_tree_no_reparse(entry_path, target)
            elif entry.is_file(follow_symlinks=False):
                shutil.copy2(entry_path, target)


def backup_item(
    src: Path,
    backup_dir: Path,
    *,
    label: str = "",
    lock_backup_dir_hook: Callable[[Path], None] | None = None,
) -> Path:
    source = Path(os.path.abspath(src))
    check_not_reparse_point(source)
    ensure_safe_dir(backup_dir, pre_acl_hook=lock_backup_dir_hook)

    stamp = time.strftime("%Y%m%d-%H%M%S")
    suffix = secrets.token_hex(2)
    base = label or source.name
    dst = Path(os.path.abspath(backup_dir)) / f"{base}.{stamp}-{suffix}.bak"
    check_not_reparse_point(dst)

    if source.is_dir():
        copy_tree_no_reparse(source, dst)
    else:
        shutil.copy2(source, dst)
    return dst


def tail_text_lines(
    path: Path,
    *,
    max_lines: int = 200,
    max_bytes: int = 512_000,
) -> str:
    if max_lines <= 0:
        return ""
    target = Path(os.path.abspath(path))
    try:
        if not target.is_file() or is_reparse_point(target):
            return ""
        with open(target, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            start = max(0, size - max_bytes)
            f.seek(start)
            raw = f.read()
    except (OSError, EnvironmentCheckError):
        return ""

    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    if start > 0 and len(lines) > 1:
        # 丢弃因字节截断产生的首行残片
        lines = lines[1:]
    return "\n".join(lines[-max_lines:])


def read_log_since(
    path: Path,
    offset: int,
    *,
    max_bytes: int = 1_048_576,
) -> tuple[str, int]:
    target = Path(os.path.abspath(path))
    try:
        if not target.is_file() or is_reparse_point(target):
            return "", 0
        with open(target, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            # 若日志被轮转或截断（size < offset），自动归零重读
            effective_offset = 0 if size < max(0, offset) else max(0, offset)
            if size - effective_offset > max_bytes:
                effective_offset = size - max_bytes
            f.seek(effective_offset)
            chunk = f.read()
            new_offset = f.tell()
    except (OSError, EnvironmentCheckError):
        return "", offset

    return chunk.decode("utf-8", errors="replace"), new_offset


__all__ = [
    "atomic_copy_file",
    "atomic_write_bytes",
    "atomic_write_text",
    "backup_item",
    "check_not_reparse_point",
    "copy_tree_no_reparse",
    "ensure_safe_dir",
    "is_reparse_point",
    "read_log_since",
    "replace_with_retry",
    "sha256_file",
    "tail_text_lines",
    "tree_has_reparse_point",
]

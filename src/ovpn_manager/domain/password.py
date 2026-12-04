from __future__ import annotations

import hashlib
import hmac
import secrets
import string

from ovpn_manager.domain.errors import ValidationError

PBKDF2_ALGORITHM = "pbkdf2_sha256"
DEFAULT_ITERATIONS = 600_000
MIN_ITERATIONS = 100_000
MAX_ITERATIONS = 5_000_000
DEFAULT_SALT_BYTES = 16
MIN_SALT_BYTES = 16
MAX_SALT_BYTES = 64
DIGEST_BYTES = 32

MIN_PASSWORD_UTF8_BYTES = 12
MAX_PASSWORD_UTF8_BYTES = 1024
SAFE_PASSWORD_SYMBOLS = "!@#%^&*-_=+"

_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_DUMMY_SALT = secrets.token_bytes(DEFAULT_SALT_BYTES)
_DUMMY_DIGEST = bytes(DIGEST_BYTES)
_SYS_RNG = secrets.SystemRandom()


def _has_forbidden_control_char(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            return True
        if 0x80 <= code <= 0x9F:
            return True
        if code in (0x2028, 0x2029):
            return True
    return False


def validate_password_strength(password: str) -> None:
    if not isinstance(password, str):
        raise ValidationError("密码类型无效。", field="password")
    if _has_forbidden_control_char(password):
        raise ValidationError(
            "密码不能包含换行、制表符或其他控制字符。",
            field="password",
        )
    try:
        encoded = password.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValidationError("密码包含非法 Unicode 字符。", field="password") from exc

    if len(encoded) < MIN_PASSWORD_UTF8_BYTES:
        raise ValidationError(
            f"密码长度至少需要 {MIN_PASSWORD_UTF8_BYTES} 字节。",
            field="password",
        )
    if len(encoded) > MAX_PASSWORD_UTF8_BYTES:
        raise ValidationError(
            f"密码 UTF-8 字节长度不能超过 {MAX_PASSWORD_UTF8_BYTES}。",
            field="password",
        )


def generate_strong_password(length: int = 20) -> str:
    if isinstance(length, bool) or not isinstance(length, int) or not (12 <= length <= 128):
        raise ValidationError("随机密码长度必须在 12 到 128 之间。", field="password")

    pools = (
        string.ascii_lowercase,
        string.ascii_uppercase,
        string.digits,
        SAFE_PASSWORD_SYMBOLS,
    )
    all_chars = "".join(pools)
    chars = [_SYS_RNG.choice(pool) for pool in pools]
    chars.extend(_SYS_RNG.choice(all_chars) for _ in range(length - len(pools)))
    _SYS_RNG.shuffle(chars)
    candidate = "".join(chars)
    validate_password_strength(candidate)
    return candidate


def _parse_password_hash(stored_hash: str) -> tuple[int, bytes, bytes]:
    if not isinstance(stored_hash, str) or stored_hash != stored_hash.strip():
        raise ValidationError("密码哈希格式无效（包含首尾空白或类型错误）。", field="password_hash")

    parts = stored_hash.split("$")
    if len(parts) != 4:
        raise ValidationError(
            "密码哈希必须为 pbkdf2_sha256$<iterations>$<salt_hex>$<digest_hex> 四段格式。",
            field="password_hash",
        )

    alg, iter_raw, salt_hex, digest_hex = parts
    if alg != PBKDF2_ALGORITHM:
        raise ValidationError(f"不支持的密码哈希算法：{alg}。", field="password_hash")

    if (
        not iter_raw
        or not iter_raw.isascii()
        or not iter_raw.isdigit()
        or iter_raw.startswith("0")
    ):
        raise ValidationError("PBKDF2 迭代次数格式无效。", field="password_hash")

    iterations = int(iter_raw)
    if not (MIN_ITERATIONS <= iterations <= MAX_ITERATIONS):
        raise ValidationError(
            f"PBKDF2 迭代次数超出允许范围（{MIN_ITERATIONS}..{MAX_ITERATIONS}）。",
            field="password_hash",
        )

    if (
        len(salt_hex) % 2 != 0
        or not (MIN_SALT_BYTES * 2 <= len(salt_hex) <= MAX_SALT_BYTES * 2)
        or any(ch not in _HEX_CHARS for ch in salt_hex)
    ):
        raise ValidationError("密码哈希盐值（salt）长度或十六进制格式无效。", field="password_hash")

    if len(digest_hex) != DIGEST_BYTES * 2 or any(ch not in _HEX_CHARS for ch in digest_hex):
        raise ValidationError("密码哈希摘要（digest）长度或十六进制格式无效。", field="password_hash")

    return iterations, bytes.fromhex(salt_hex), bytes.fromhex(digest_hex)


def validate_password_hash_format(stored_hash: str) -> None:
    _parse_password_hash(stored_hash)


def hash_password(password: str, iterations: int = DEFAULT_ITERATIONS) -> str:
    validate_password_strength(password)
    if (
        isinstance(iterations, bool)
        or not isinstance(iterations, int)
        or not (MIN_ITERATIONS <= iterations <= MAX_ITERATIONS)
    ):
        raise ValidationError(
            f"PBKDF2 迭代次数必须在 {MIN_ITERATIONS} 到 {MAX_ITERATIONS} 之间。",
            field="password",
        )

    salt = secrets.token_bytes(DEFAULT_SALT_BYTES)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations,
        dklen=DIGEST_BYTES,
    )
    return f"{PBKDF2_ALGORITHM}${iterations}${salt.hex()}${digest.hex()}"


def _run_dummy_pbkdf2(pw_bytes: bytes) -> bool:
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        pw_bytes,
        _DUMMY_SALT,
        DEFAULT_ITERATIONS,
        dklen=DIGEST_BYTES,
    )
    hmac.compare_digest(derived, _DUMMY_DIGEST)
    return False


def verify_password(password: str, stored_hash: str) -> bool:
    if not isinstance(password, str) or _has_forbidden_control_char(password):
        return _run_dummy_pbkdf2(b"")
    try:
        pw_bytes = password.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return _run_dummy_pbkdf2(b"")

    if len(pw_bytes) == 0 or len(pw_bytes) > MAX_PASSWORD_UTF8_BYTES:
        return _run_dummy_pbkdf2(b"")

    try:
        iterations, salt, expected = _parse_password_hash(stored_hash)
    except ValidationError:
        return _run_dummy_pbkdf2(pw_bytes)

    derived = hashlib.pbkdf2_hmac(
        "sha256",
        pw_bytes,
        salt,
        iterations,
        dklen=DIGEST_BYTES,
    )
    return hmac.compare_digest(derived, expected)


__all__ = [
    "DEFAULT_ITERATIONS",
    "DEFAULT_SALT_BYTES",
    "DIGEST_BYTES",
    "MAX_ITERATIONS",
    "MAX_PASSWORD_UTF8_BYTES",
    "MAX_SALT_BYTES",
    "MIN_ITERATIONS",
    "MIN_PASSWORD_UTF8_BYTES",
    "MIN_SALT_BYTES",
    "PBKDF2_ALGORITHM",
    "SAFE_PASSWORD_SYMBOLS",
    "generate_strong_password",
    "hash_password",
    "validate_password_hash_format",
    "validate_password_strength",
    "verify_password",
]

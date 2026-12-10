package domain

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	PBKDF2Algorithm     = "pbkdf2_sha256"
	DefaultIterations   = 600_000
	MinIterations       = 100_000
	MaxIterations       = 5_000_000
	DefaultSaltBytes    = 16
	MinSaltBytes        = 16
	MaxSaltBytes        = 64
	DigestBytes         = 32
	MinPasswordChars    = 12
	MaxPasswordBytes    = 127 // OpenVPN USER_PASS_LEN is 128 including NUL terminator
	MaxCredFileBytes    = 4096
	DefaultPasswordLen  = 20
	MinGeneratedPassLen = 12
	MaxGeneratedPassLen = 127
	SafePasswordSymbols = "!@#%^&*-_=+"
)

var (
	dummySalt      [DefaultSaltBytes]byte
	dummyDigest    [DigestBytes]byte
	csprngReady    bool
	pbkdf2Calls    atomic.Uint64
	lastPBKDF2Iter atomic.Int64
)

func init() {
	_, errSalt := rand.Read(dummySalt[:])
	_, errDigest := rand.Read(dummyDigest[:])
	csprngReady = errSalt == nil && errDigest == nil
}

// CSPRNGReady reports whether process startup initialized dummy verification material.
func CSPRNGReady() bool {
	return csprngReady
}

// PBKDF2CallCount returns total PBKDF2 derivations executed in this process.
func PBKDF2CallCount() uint64 {
	return pbkdf2Calls.Load()
}

// LastPBKDF2Iterations returns the iteration count of the most recent PBKDF2 derivation.
func LastPBKDF2Iterations() int64 {
	return lastPBKDF2Iter.Load()
}

// ResetLastPBKDF2Iterations clears the last-iteration gauge for tests.
func ResetLastPBKDF2Iterations() {
	lastPBKDF2Iter.Store(0)
}

type PasswordHash struct {
	Iterations int
	Salt       []byte
	Digest     []byte
}

func PBKDF2SHA256(password, salt []byte, iterations, dkLen int) []byte {
	if dkLen <= 0 || iterations <= 0 {
		return nil
	}
	pbkdf2Calls.Add(1)
	lastPBKDF2Iter.Store(int64(iterations))

	const hLen = sha256.Size
	blocks := (dkLen + hLen - 1) / hLen
	out := make([]byte, 0, blocks*hLen)
	mac := hmac.New(sha256.New, password)
	var idx [4]byte
	var uBuf [hLen]byte
	var tBuf [hLen]byte

	for block := 1; block <= blocks; block++ {
		mac.Reset()
		mac.Write(salt)
		binary.BigEndian.PutUint32(idx[:], uint32(block))
		mac.Write(idx[:])
		u := mac.Sum(uBuf[:0])
		copy(tBuf[:], u)
		for i := 1; i < iterations; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(uBuf[:0])
			for j := 0; j < hLen; j++ {
				tBuf[j] ^= u[j]
			}
		}
		out = append(out, tBuf[:]...)
	}
	return out[:dkLen]
}

func hasForbiddenPasswordControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == '\u2028' || r == '\u2029' {
			return true
		}
	}
	return false
}

// ValidatePasswordInput checks runtime credential syntax without enforcing creation length policy.
func ValidatePasswordInput(password string) error {
	if len(password) == 0 || len(password) > MaxPasswordBytes {
		return ErrInvalidPassword
	}
	if !utf8.ValidString(password) || hasForbiddenPasswordControl(password) {
		return ErrInvalidPassword
	}
	return nil
}

// ValidatePasswordStrength enforces policy for newly created or rotated account passwords.
func ValidatePasswordStrength(password string) error {
	if !utf8.ValidString(password) {
		return newValidationError("password", "密码包含非法 UTF-8 字符。")
	}
	if hasForbiddenPasswordControl(password) {
		return newValidationError("password", "密码不能包含换行、制表符或其他控制字符。")
	}
	if utf8.RuneCountInString(password) < MinPasswordChars {
		return newValidationError("password", fmt.Sprintf("密码长度至少需要 %d 位字符。", MinPasswordChars))
	}
	if len(password) > MaxPasswordBytes {
		return newValidationError("password", fmt.Sprintf("密码 UTF-8 字节长度不能超过 %d（OpenVPN 协议上限）。", MaxPasswordBytes))
	}
	return nil
}

func GenerateStrongPassword(length int) (string, error) {
	if length == 0 {
		length = DefaultPasswordLen
	}
	if length < MinGeneratedPassLen || length > MaxGeneratedPassLen {
		return "", newValidationError("password", fmt.Sprintf("随机密码长度必须在 %d 到 %d 之间。", MinGeneratedPassLen, MaxGeneratedPassLen))
	}

	pools := []string{
		"abcdefghijklmnopqrstuvwxyz",
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
		"0123456789",
		SafePasswordSymbols,
	}
	allChars := strings.Join(pools, "")
	buf := make([]byte, 0, length)

	pick := func(pool string) (byte, error) {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(pool))))
		if err != nil {
			return 0, err
		}
		return pool[n.Int64()], nil
	}

	for _, pool := range pools {
		ch, err := pick(pool)
		if err != nil {
			return "", err
		}
		buf = append(buf, ch)
	}
	for len(buf) < length {
		ch, err := pick(allChars)
		if err != nil {
			return "", err
		}
		buf = append(buf, ch)
	}

	for i := len(buf) - 1; i > 0; i-- {
		jBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		j := int(jBig.Int64())
		buf[i], buf[j] = buf[j], buf[i]
	}

	candidate := string(buf)
	if err := ValidatePasswordStrength(candidate); err != nil {
		return "", err
	}
	return candidate, nil
}

func parseDecimalIterations(s string) (int, error) {
	if len(s) == 0 || s[0] < '1' || s[0] > '9' {
		return 0, ErrInvalidHash
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, ErrInvalidHash
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < MinIterations || v > MaxIterations {
		return 0, ErrInvalidHash
	}
	return v, nil
}

func ParsePasswordHash(stored string) (PasswordHash, error) {
	if stored != strings.TrimSpace(stored) {
		return PasswordHash{}, ErrInvalidHash
	}
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != PBKDF2Algorithm {
		return PasswordHash{}, ErrInvalidHash
	}
	iterations, err := parseDecimalIterations(parts[1])
	if err != nil {
		return PasswordHash{}, ErrInvalidHash
	}
	salt, err := hex.DecodeString(parts[2])
	if err != nil || len(salt) < MinSaltBytes || len(salt) > MaxSaltBytes {
		return PasswordHash{}, ErrInvalidHash
	}
	digest, err := hex.DecodeString(parts[3])
	if err != nil || len(digest) != DigestBytes {
		return PasswordHash{}, ErrInvalidHash
	}
	return PasswordHash{
		Iterations: iterations,
		Salt:       salt,
		Digest:     digest,
	}, nil
}

func ValidatePasswordHashFormat(stored string) error {
	if _, err := ParsePasswordHash(stored); err != nil {
		return newValidationError("password_hash", "密码哈希必须为合法的 pbkdf2_sha256$<iterations>$<salt_hex>$<digest_hex> 格式。")
	}
	return nil
}

func HashPassword(password string, iterations int) (string, error) {
	if err := ValidatePasswordStrength(password); err != nil {
		return "", err
	}
	if iterations == 0 {
		iterations = DefaultIterations
	}
	if iterations < MinIterations || iterations > MaxIterations {
		return "", newValidationError("password", fmt.Sprintf("PBKDF2 迭代次数必须在 %d 到 %d 之间。", MinIterations, MaxIterations))
	}
	salt := make([]byte, DefaultSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	digest := PBKDF2SHA256([]byte(password), salt, iterations, DigestBytes)
	return fmt.Sprintf("%s$%d$%s$%s", PBKDF2Algorithm, iterations, hex.EncodeToString(salt), hex.EncodeToString(digest)), nil
}

func BurnDummyVerify(password string) {
	actual := PBKDF2SHA256([]byte(password), dummySalt[:], DefaultIterations, DigestBytes)
	_ = subtle.ConstantTimeCompare(actual, dummyDigest[:])
}

// VerifyUsersConstantTime always executes one PBKDF2 derivation and constant-time compare
// regardless of whether the account is missing, disabled, expired, or has an invalid hash.
func VerifyUsersConstantTime(username, password string, users []Account, now time.Time) bool {
	if !csprngReady {
		return false
	}
	today := now.In(time.Local).Format(dateLayout)
	targetIter := DefaultIterations
	targetSalt := dummySalt[:]
	targetDigest := dummyDigest[:]

	var found int32
	var enabled int32
	var notExpired int32

	for i := range users {
		if subtle.ConstantTimeCompare([]byte(users[i].Username), []byte(username)) == 1 {
			if ph, err := ParsePasswordHash(users[i].PasswordHash); err == nil {
				targetIter = ph.Iterations
				targetSalt = ph.Salt
				targetDigest = ph.Digest
				found = 1
			} else {
				targetIter = DefaultIterations
				targetSalt = dummySalt[:]
				targetDigest = dummyDigest[:]
				found = 0
			}
			if users[i].Enabled {
				enabled = 1
			} else {
				enabled = 0
			}
			if users[i].ExpiresAt == "" || today <= users[i].ExpiresAt {
				notExpired = 1
			} else {
				notExpired = 0
			}
		}
	}

	actual := PBKDF2SHA256([]byte(password), targetSalt, targetIter, DigestBytes)
	digestMatch := subtle.ConstantTimeCompare(actual, targetDigest)
	ok := subtle.ConstantTimeEq(found, 1) &
		subtle.ConstantTimeEq(enabled, 1) &
		subtle.ConstantTimeEq(notExpired, 1) &
		digestMatch
	return ok == 1
}

func readLimited(r io.Reader, maxBytes int64) ([]byte, error) {
	limited := io.LimitReader(r, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrInputTooLarge
	}
	return data, nil
}

// ParseCredentials reads an OpenVPN via-file credential stream (username on line 1, password on line 2).
func ParseCredentials(r io.Reader) (string, string, error) {
	data, err := readLimited(r, MaxCredFileBytes)
	if err != nil {
		return "", "", err
	}
	if !utf8.Valid(data) {
		return "", "", ErrInvalidCredentials
	}
	normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
	if strings.ContainsRune(normalized, '\r') {
		return "", "", ErrInvalidCredentials
	}
	lines := strings.Split(normalized, "\n")
	if !(len(lines) == 2 || (len(lines) == 3 && lines[2] == "")) {
		return "", "", ErrInvalidCredentials
	}
	username := lines[0]
	if err := ValidateUsername(username); err != nil {
		return "", "", ErrInvalidUsername
	}
	password := lines[1]
	if err := ValidatePasswordInput(password); err != nil {
		return "", "", ErrInvalidPassword
	}
	return username, password, nil
}

// OpenVPN via-file credential verifier.
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxCredFileBytes  = 4096
	maxUsersCSVBytes  = 4 * 1024 * 1024
	maxUsernameBytes  = 64
	maxPasswordBytes  = 1024
	minIterations     = 100_000
	maxIterations     = 5_000_000
	defaultIterations = 600_000
	minSaltBytes      = 16
	maxSaltBytes      = 64
	keyLength         = 32
	hashAlgorithm     = "pbkdf2_sha256"
	usersCSVColumns   = 6
	dateLayout        = "2006-01-02"
)

var (
	errInputTooLarge      = errors.New("input exceeds maximum allowed size")
	errInvalidCredentials = errors.New("invalid credential file")
	errInvalidUsername    = errors.New("invalid username")
	errInvalidPassword    = errors.New("invalid password")
	errInvalidHash        = errors.New("invalid password hash")
	errInvalidCSV         = errors.New("invalid users.csv")
	errIrregularFile      = errors.New("non-regular file rejected")
)

var openvpnReservedNames = map[string]struct{}{
	"default": {},
	"undef":   {},
	"server":  {},
	"ca":      {},
	"client":  {},
	"all":     {},
}

var windowsReservedStems = map[string]struct{}{
	"con":  {},
	"prn":  {},
	"aux":  {},
	"nul":  {},
	"com1": {},
	"com2": {},
	"com3": {},
	"com4": {},
	"com5": {},
	"com6": {},
	"com7": {},
	"com8": {},
	"com9": {},
	"lpt1": {},
	"lpt2": {},
	"lpt3": {},
	"lpt4": {},
	"lpt5": {},
	"lpt6": {},
	"lpt7": {},
	"lpt8": {},
	"lpt9": {},
}

var (
	dummySalt      [minSaltBytes]byte
	dummyDigest    [keyLength]byte
	csprngReady    bool
	pbkdf2Calls    atomic.Uint64
	lastPBKDF2Iter atomic.Int64
)

func init() {
	_, errSalt := rand.Read(dummySalt[:])
	_, errDigest := rand.Read(dummyDigest[:])
	csprngReady = errSalt == nil && errDigest == nil
}

type passwordHash struct {
	iterations int
	salt       []byte
	digest     []byte
}

type userRecord struct {
	username  string
	hash      passwordHash
	enabled   bool
	fixedIP   string
	expiresAt string
	iroutes   []string
}

func pbkdf2SHA256(password, salt []byte, iterations, dkLen int) []byte {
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

func readLimited(r io.Reader, maxBytes int64) ([]byte, error) {
	limited := io.LimitReader(r, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errInputTooLarge
	}
	return data, nil
}

func validateUsername(username string) error {
	if len(username) < 1 || len(username) > maxUsernameBytes {
		return errInvalidUsername
	}
	c0 := username[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9')) {
		return errInvalidUsername
	}
	if username[len(username)-1] == '.' {
		return errInvalidUsername
	}
	for i := 1; i < len(username); i++ {
		c := username[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return errInvalidUsername
		}
	}

	lower := strings.ToLower(username)
	if _, reserved := openvpnReservedNames[lower]; reserved {
		return errInvalidUsername
	}
	stem := lower
	if dot := strings.IndexByte(lower, '.'); dot >= 0 {
		stem = lower[:dot]
	}
	if _, reserved := windowsReservedStems[stem]; reserved {
		return errInvalidUsername
	}
	return nil
}

func validatePassword(password string) error {
	if len(password) == 0 || len(password) > maxPasswordBytes {
		return errInvalidPassword
	}
	if !utf8.ValidString(password) {
		return errInvalidPassword
	}
	for _, r := range password {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == '\u2028' || r == '\u2029' {
			return errInvalidPassword
		}
	}
	return nil
}

func parseDecimalIterations(s string) (int, error) {
	if len(s) == 0 || s[0] < '1' || s[0] > '9' {
		return 0, errInvalidHash
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errInvalidHash
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < minIterations || v > maxIterations {
		return 0, errInvalidHash
	}
	return v, nil
}

func parsePasswordHash(stored string) (passwordHash, error) {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != hashAlgorithm {
		return passwordHash{}, errInvalidHash
	}
	iterations, err := parseDecimalIterations(parts[1])
	if err != nil {
		return passwordHash{}, errInvalidHash
	}
	salt, err := hex.DecodeString(parts[2])
	if err != nil || len(salt) < minSaltBytes || len(salt) > maxSaltBytes {
		return passwordHash{}, errInvalidHash
	}
	digest, err := hex.DecodeString(parts[3])
	if err != nil || len(digest) != keyLength {
		return passwordHash{}, errInvalidHash
	}
	return passwordHash{
		iterations: iterations,
		salt:       salt,
		digest:     digest,
	}, nil
}

func parseCredentials(r io.Reader) (string, string, error) {
	data, err := readLimited(r, maxCredFileBytes)
	if err != nil {
		return "", "", err
	}
	if !utf8.Valid(data) {
		return "", "", errInvalidCredentials
	}
	normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
	if strings.ContainsRune(normalized, '\r') {
		return "", "", errInvalidCredentials
	}
	lines := strings.Split(normalized, "\n")
	if !(len(lines) == 2 || (len(lines) == 3 && lines[2] == "")) {
		return "", "", errInvalidCredentials
	}
	username := lines[0]
	if err := validateUsername(username); err != nil {
		return "", "", err
	}
	password := lines[1]
	if err := validatePassword(password); err != nil {
		return "", "", err
	}
	return username, password, nil
}

func validateExpiresAt(expiresAt string) error {
	if expiresAt == "" {
		return nil
	}
	if len(expiresAt) != 10 || expiresAt[4] != '-' || expiresAt[7] != '-' {
		return errInvalidCSV
	}
	for i := 0; i < 10; i++ {
		if i == 4 || i == 7 {
			continue
		}
		if expiresAt[i] < '0' || expiresAt[i] > '9' {
			return errInvalidCSV
		}
	}
	t, err := time.Parse(dateLayout, expiresAt)
	if err != nil || t.Year() < 1 || t.Format(dateLayout) != expiresAt {
		return errInvalidCSV
	}
	return nil
}

func parseIRoutes(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ";")
	out := make([]string, 0, len(parts))
	for _, tok := range parts {
		if tok == "" || strings.IndexFunc(tok, unicode.IsSpace) >= 0 {
			return nil, errInvalidCSV
		}
		pfx, err := netip.ParsePrefix(tok)
		if err != nil || !pfx.IsValid() || !pfx.Addr().Is4() || pfx != pfx.Masked() {
			return nil, errInvalidCSV
		}
		bits := pfx.Bits()
		if bits < 8 || bits > 30 {
			return nil, errInvalidCSV
		}
		out = append(out, pfx.String())
	}
	return out, nil
}

func loadUsers(r io.Reader) ([]userRecord, error) {
	data, err := readLimited(r, maxUsersCSVBytes)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return []userRecord{}, nil
	}
	if bytes.HasPrefix(data, []byte{0xef, 0xbb, 0xbf}) {
		return nil, errInvalidCSV
	}
	if !utf8.Valid(data) {
		return nil, errInvalidCSV
	}
	normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
	if strings.ContainsRune(normalized, '\r') {
		return nil, errInvalidCSV
	}

	reader := csv.NewReader(strings.NewReader(normalized))
	reader.FieldsPerRecord = usersCSVColumns
	records, err := reader.ReadAll()
	if err != nil || len(records) == 0 {
		return nil, errInvalidCSV
	}

	hdr := records[0]
	if len(hdr) != usersCSVColumns ||
		hdr[0] != "username" ||
		hdr[1] != "password_hash" ||
		hdr[2] != "enabled" ||
		hdr[3] != "fixed_ip" ||
		hdr[4] != "expires_at" ||
		hdr[5] != "iroutes" {
		return nil, errInvalidCSV
	}

	users := make([]userRecord, 0, len(records)-1)
	seen := make(map[string]struct{}, len(records)-1)
	for _, rec := range records[1:] {
		if len(rec) != usersCSVColumns {
			return nil, errInvalidCSV
		}
		uname := rec[0]
		if err := validateUsername(uname); err != nil {
			return nil, errInvalidCSV
		}
		lower := strings.ToLower(uname)
		if _, exists := seen[lower]; exists {
			return nil, errInvalidCSV
		}
		seen[lower] = struct{}{}

		ph, err := parsePasswordHash(rec[1])
		if err != nil {
			return nil, errInvalidCSV
		}

		var enabled bool
		switch rec[2] {
		case "1":
			enabled = true
		case "0":
			enabled = false
		default:
			return nil, errInvalidCSV
		}

		fixedIP := rec[3]
		if fixedIP != "" {
			addr, err := netip.ParseAddr(fixedIP)
			if err != nil || !addr.Is4() {
				return nil, errInvalidCSV
			}
		}

		expiresAt := rec[4]
		if err := validateExpiresAt(expiresAt); err != nil {
			return nil, errInvalidCSV
		}

		iroutes, err := parseIRoutes(rec[5])
		if err != nil {
			return nil, errInvalidCSV
		}

		users = append(users, userRecord{
			username:  uname,
			hash:      ph,
			enabled:   enabled,
			fixedIP:   fixedIP,
			expiresAt: expiresAt,
			iroutes:   iroutes,
		})
	}
	return users, nil
}

func burnDummyVerify(password string) {
	actual := pbkdf2SHA256([]byte(password), dummySalt[:], defaultIterations, keyLength)
	_ = subtle.ConstantTimeCompare(actual, dummyDigest[:])
}

func isExpiredOn(expiresAt, today string) bool {
	return expiresAt != "" && today > expiresAt
}

func verifyUsersConstantTime(username, password string, users []userRecord, now time.Time) bool {
	today := now.In(time.Local).Format(dateLayout)
	targetIter := defaultIterations
	targetSalt := dummySalt[:]
	targetDigest := dummyDigest[:]
	found := 0
	enabled := 0
	notExpired := 0

	for i := range users {
		if subtle.ConstantTimeCompare([]byte(users[i].username), []byte(username)) == 1 {
			targetIter = users[i].hash.iterations
			targetSalt = users[i].hash.salt
			targetDigest = users[i].hash.digest
			found = 1
			if users[i].enabled {
				enabled = 1
			} else {
				enabled = 0
			}
			if !isExpiredOn(users[i].expiresAt, today) {
				notExpired = 1
			} else {
				notExpired = 0
			}
		}
	}

	actual := pbkdf2SHA256([]byte(password), targetSalt, targetIter, keyLength)
	digestMatch := subtle.ConstantTimeCompare(actual, targetDigest)
	ok := subtle.ConstantTimeEq(int32(found), 1) &
		subtle.ConstantTimeEq(int32(enabled), 1) &
		subtle.ConstantTimeEq(int32(notExpired), 1) &
		digestMatch
	return ok == 1
}

func authenticateAt(credReader, usersReader io.Reader, now time.Time) bool {
	if !csprngReady {
		return false
	}
	username, password, err := parseCredentials(credReader)
	if err != nil {
		return false
	}
	users, err := loadUsers(usersReader)
	if err != nil {
		burnDummyVerify(password)
		return false
	}
	return verifyUsersConstantTime(username, password, users, now)
}

func authenticate(credReader, usersReader io.Reader) bool {
	return authenticateAt(credReader, usersReader, time.Now())
}

func openRegularFile(path string) (*os.File, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !linfo.Mode().IsRegular() {
		return nil, errIrregularFile
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() {
		_ = f.Close()
		if err != nil {
			return nil, err
		}
		return nil, errIrregularFile
	}
	return f, nil
}

func authenticateFilesAt(credPath, usersCSVPath string, now time.Time) bool {
	if !csprngReady {
		return false
	}
	credFile, err := openRegularFile(credPath)
	if err != nil {
		return false
	}
	username, password, credErr := parseCredentials(credFile)
	_ = credFile.Close()
	if credErr != nil {
		return false
	}

	usersFile, err := openRegularFile(usersCSVPath)
	if err != nil {
		burnDummyVerify(password)
		return false
	}
	users, loadErr := loadUsers(usersFile)
	_ = usersFile.Close()
	if loadErr != nil {
		burnDummyVerify(password)
		return false
	}
	return verifyUsersConstantTime(username, password, users, now)
}

func authenticateFiles(credPath, usersCSVPath string) bool {
	return authenticateFilesAt(credPath, usersCSVPath, time.Now())
}

func resolveUsersCSVPath() (string, error) {
	exePath, err := os.Executable()
	if err != nil {
		return "", err
	}
	realExe, err := filepath.EvalSymlinks(exePath)
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(realExe), "users.csv"), nil
}

func run(args []string, resolveCSV func() (string, error)) int {
	if len(args) != 2 {
		return 1
	}
	csvPath, err := resolveCSV()
	if err != nil {
		return 1
	}
	if authenticateFiles(args[1], csvPath) {
		return 0
	}
	return 1
}

func main() {
	os.Exit(run(os.Args, resolveUsersCSVPath))
}

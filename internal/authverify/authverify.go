package authverify

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/infra"
)

const (
	Subcommand      = "auth-verify"
	EvictSubcommand = "auth-evict"

	ExitCodeAllow    = 0
	ExitCodeDeny     = 1
	ExitCodeDeferred = 2

	openVPNTokenPrefix = "SESS_ID_AT_"
	openVPNTokenLen    = 91
)

var errIrregularFile = errors.New("non-regular file rejected")

type authEnv struct {
	SessionState         string
	SessionID            string
	UVSession            string
	UVReconnect          string
	AuthControlFile      string
	AuthFailedReasonFile string
	UntrustedIP          string
	UntrustedIP6         string
	UntrustedPort        string
}

func readAuthEnvFromOS() authEnv {
	return authEnv{
		SessionState:         strings.TrimSpace(os.Getenv("session_state")),
		SessionID:            strings.TrimSpace(os.Getenv("session_id")),
		UVSession:            strings.TrimSpace(os.Getenv("UV_SESSION")),
		UVReconnect:          strings.TrimSpace(os.Getenv("UV_RECONNECT")),
		AuthControlFile:      strings.TrimSpace(os.Getenv("auth_control_file")),
		AuthFailedReasonFile: strings.TrimSpace(os.Getenv("auth_failed_reason_file")),
		UntrustedIP:          strings.TrimSpace(os.Getenv("untrusted_ip")),
		UntrustedIP6:         strings.TrimSpace(os.Getenv("untrusted_ip6")),
		UntrustedPort:        strings.TrimSpace(os.Getenv("untrusted_port")),
	}
}

type runOptions struct {
	env        *authEnv
	now        func() time.Time
	acl        infra.ACLManager
	selfExeFn  func() (string, error)
	spawnEvict func(selfExe, dataDir, openvpnDir, username, controlFile, excludeRealAddr string) error
}

// openRegularFileWith checks Lstat before opening and f.Stat after opening so symlinks,
// directories, and named pipes cannot trigger blocking reads or TOCTOU redirection.
func openRegularFileWith(
	path string,
	lstatFn func(string) (os.FileInfo, error),
	openFn func(string) (*os.File, error),
) (*os.File, error) {
	linfo, err := lstatFn(path)
	if err != nil {
		return nil, err
	}
	if !linfo.Mode().IsRegular() {
		return nil, errIrregularFile
	}
	f, err := openFn(path)
	if err != nil {
		return nil, err
	}
	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		_ = f.Close()
		return nil, errIrregularFile
	}
	return f, nil
}

func openRegularFile(path string) (*os.File, error) {
	return openRegularFileWith(path, os.Lstat, openFileNoFollow)
}

func isOpenVPNAuthToken(password string) bool {
	_, _, ok := parseOpenVPNAuthToken(password)
	return ok
}

func normalizeOpenVPNSessionID(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, openVPNTokenPrefix)
	if s == "" {
		return ""
	}
	return strings.NewReplacer("-", "+", "_", "/").Replace(s)
}

// parseOpenVPNAuthToken validates OpenVPN's 91-char SESS_ID_AT_<80 base64 chars>
// auth-gen-token format and extracts the 12-byte base64 server session ID (bytes 0..12)
// and 64-bit big-endian initial_timestamp (bytes 12..20 of the 60-byte decoded payload:
// 12B sessid + 8B initial_ts + 8B ts + 32B HMAC-SHA256).
func parseOpenVPNAuthToken(password string) (tokenSessionID string, initialTS uint64, ok bool) {
	if len(password) != openVPNTokenLen || !strings.HasPrefix(password, openVPNTokenPrefix) {
		return "", 0, false
	}
	b64 := password[len(openVPNTokenPrefix):]
	// Accept both standard base64 and URL-safe base64 characters without padding (80 chars -> 60 bytes).
	norm := strings.NewReplacer("-", "+", "_", "/").Replace(b64)
	raw, err := base64.StdEncoding.DecodeString(norm)
	if err != nil || len(raw) != 60 {
		return "", 0, false
	}
	return base64.StdEncoding.EncodeToString(raw[0:12]), binary.BigEndian.Uint64(raw[12:20]), true
}

func resolveUsersCSVPathWith(exeFn func() (string, error)) (string, error) {
	exePath, err := exeFn()
	if err != nil {
		return "", err
	}
	realExe, err := filepath.EvalSymlinks(exePath)
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(realExe), "users.csv"), nil
}

// ResolveUsersCSVPath locates users.csv co-located beside the running executable, ignoring env vars.
func ResolveUsersCSVPath() (string, error) {
	return resolveUsersCSVPathWith(os.Executable)
}

func writeAuthFailedReason(reasonFile, reason string) {
	p := strings.TrimSpace(reasonFile)
	r := strings.TrimSpace(reason)
	if p == "" || r == "" {
		return
	}
	if err := infra.CheckNotReparsePoint(p); err != nil {
		return
	}
	if info, err := os.Lstat(p); err == nil && !info.Mode().IsRegular() {
		return
	}
	f, err := openFileWriteNoFollow(p, 0o600)
	if err != nil {
		return
	}
	_, _ = f.WriteString(r + "\n")
	_ = f.Close()
}

func checkLedgerContinuation(ledger *infra.ActiveSessionLedger, username, uvSession, envSessionID, authToken string, duplicateCN bool, reasonFile string) bool {
	if ledger == nil || strings.TrimSpace(ledger.DataDir) == "" {
		return true
	}
	rec, ok, err := ledger.Check(username)
	if err != nil {
		// Fail closed if the session ledger cannot be read during token/reconnect verification.
		return false
	}
	if !ok {
		return true
	}
	if rec.Kicked {
		writeAuthFailedReason(reasonFile, infra.KickReasonAdminKick)
		return false
	}
	if authToken != "" {
		tokSess, initialTS, validTok := parseOpenVPNAuthToken(authToken)
		if !validTok {
			writeAuthFailedReason(reasonFile, infra.KickReasonAdminKick)
			return false
		}
		effTokenSess := normalizeOpenVPNSessionID(envSessionID)
		if effTokenSess == "" {
			effTokenSess = tokSess
		}
		if rec.HasAllowedTokenSession(effTokenSess) {
			// Explicitly authorized server-generated session_id minted after the last admin kick/reset.
			// Immune to same-second clock collisions without any wall-clock sleep.
		} else if !duplicateCN && len(rec.AllowedTokenSessions) > 0 && effTokenSess != "" {
			writeAuthFailedReason(reasonFile, infra.KickReasonSessionReplaced)
			return false
		} else if rec.MinTokenIssuedAt > 0 && initialTS < uint64(rec.MinTokenIssuedAt) {
			writeAuthFailedReason(reasonFile, infra.KickReasonAdminKick)
			return false
		}
	}
	if !duplicateCN && uvSession != "" && rec.Session != "" && infra.BoundLedgerSessionID(rec.Session) != infra.BoundLedgerSessionID(uvSession) {
		writeAuthFailedReason(reasonFile, infra.KickReasonSessionReplaced)
		return false
	}
	return true
}

func buildValidUserSet(users []domain.Account) map[string]struct{} {
	out := make(map[string]struct{}, len(users))
	for _, u := range users {
		out[strings.ToLower(strings.TrimSpace(u.Username))] = struct{}{}
	}
	return out
}

func findUserAccount(users []domain.Account, username string) (domain.Account, bool) {
	for i := range users {
		if users[i].Username == username {
			return users[i], true
		}
	}
	return domain.Account{}, false
}

func parseAuthVerifyArgs(args []string) (dataDir, openvpnDir, credPath string, ok bool) {
	if len(args) == 0 {
		return "", "", "", false
	}
	seenDataDir := false
	seenOpenVPNDir := false
	i := 0
	for i < len(args)-1 {
		switch args[i] {
		case "--data-dir":
			if seenDataDir || i+1 >= len(args)-1 || strings.TrimSpace(args[i+1]) == "" {
				return "", "", "", false
			}
			seenDataDir = true
			dataDir = args[i+1]
			i += 2
		case "--openvpn-dir":
			if seenOpenVPNDir || i+1 >= len(args)-1 || strings.TrimSpace(args[i+1]) == "" {
				return "", "", "", false
			}
			seenOpenVPNDir = true
			openvpnDir = args[i+1]
			i += 2
		default:
			return "", "", "", false
		}
	}
	if i != len(args)-1 || strings.TrimSpace(args[i]) == "" || args[i] == "--data-dir" || args[i] == "--openvpn-dir" {
		return "", "", "", false
	}
	return dataDir, openvpnDir, args[i], true
}

func runWithOptions(args []string, resolveCSV func() (string, error), opts runOptions) int {
	explicitDataDir, explicitOpenVPNDir, credPath, ok := parseAuthVerifyArgs(args)
	if !ok {
		return ExitCodeDeny
	}

	var (
		dataDir    string
		csvPath    string
		openVPNDir string
	)
	if explicitOpenVPNDir != "" {
		absOvpn, err := filepath.Abs(explicitOpenVPNDir)
		if err != nil {
			return ExitCodeDeny
		}
		openVPNDir = absOvpn
	} else if envOvpn := strings.TrimSpace(os.Getenv(domain.AuthOpenVPNDirEnvKey)); resolveCSV == nil && envOvpn != "" {
		absOvpn, err := filepath.Abs(envOvpn)
		if err != nil {
			return ExitCodeDeny
		}
		openVPNDir = absOvpn
	}
	if explicitDataDir != "" {
		absDir, err := filepath.Abs(explicitDataDir)
		if err != nil {
			return ExitCodeDeny
		}
		dataDir = absDir
		csvPath = filepath.Join(dataDir, "users.csv")
	} else if envDir := strings.TrimSpace(os.Getenv(domain.AuthDataDirEnvKey)); resolveCSV == nil && envDir != "" {
		absDir, err := filepath.Abs(envDir)
		if err != nil {
			return ExitCodeDeny
		}
		dataDir = absDir
		csvPath = filepath.Join(dataDir, "users.csv")
	} else {
		if resolveCSV == nil {
			resolveCSV = ResolveUsersCSVPath
		}
		resolved, err := resolveCSV()
		if err != nil || strings.TrimSpace(resolved) == "" {
			return ExitCodeDeny
		}
		csvPath = resolved
		dataDir = filepath.Dir(csvPath)
	}

	if !domain.CSPRNGReady() {
		return ExitCodeDeny
	}

	nowFn := opts.now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()

	env := readAuthEnvFromOS()
	if opts.env != nil {
		env = *opts.env
	}

	credFile, err := openRegularFile(credPath)
	if err != nil {
		return ExitCodeDeny
	}
	username, password, credErr := domain.ParseCredentials(credFile)
	_ = credFile.Close()
	if credErr != nil {
		return ExitCodeDeny
	}

	isTokenFastPath := env.SessionState == "Authenticated" && isOpenVPNAuthToken(password)
	parsedCfg, hasCfg := readServerConfigForAuth(dataDir, openVPNDir)
	duplicateCN := hasCfg && parsedCfg.Network.DuplicateCN
	ledger := &infra.ActiveSessionLedger{
		DataDir: dataDir,
		ACL:     opts.acl,
		Now:     nowFn,
	}
	serverTokenSess := normalizeOpenVPNSessionID(env.SessionID)
	shouldTrackLedger := strings.TrimSpace(dataDir) != "" && (env.UVSession != "" || serverTokenSess != "" || hasCfg)

	// Capture the account's revocation epoch BEFORE reading users.csv and running PBKDF2.
	// If an administrator resets the password or kicks/deletes the account while PBKDF2 is in flight,
	// RecordFreshLoginWithEpoch sees the epoch bump and rejects the stale old-password login cleanly.
	var (
		preRevocationEpoch uint64
		hasPreEpoch        bool
	)
	if !isTokenFastPath && shouldTrackLedger {
		preRec, _, preErr := ledger.Check(username)
		if preErr != nil {
			domain.BurnDummyVerify(password)
			return ExitCodeDeny
		}
		preRevocationEpoch = preRec.RevocationEpoch
		hasPreEpoch = true
	}

	usersFile, err := openRegularFile(csvPath)
	if err != nil {
		if !isTokenFastPath {
			domain.BurnDummyVerify(password)
		}
		return ExitCodeDeny
	}
	users, loadErr := domain.ParseUsersCSV(usersFile)
	_ = usersFile.Close()
	if loadErr != nil {
		if !isTokenFastPath {
			domain.BurnDummyVerify(password)
		}
		return ExitCodeDeny
	}

	// Fast path for OpenVPN 2.7 `auth-gen-token <N> external-auth` renegotiations:
	// OpenVPN has already cryptographically verified the HMAC auth-token and set session_state=Authenticated.
	if isTokenFastPath {
		acct, found := findUserAccount(users, username)
		if !found || !acct.Enabled || acct.IsExpired(now) {
			return ExitCodeDeny
		}
		if !checkLedgerContinuation(ledger, username, env.UVSession, env.SessionID, password, duplicateCN, env.AuthFailedReasonFile) {
			return ExitCodeDeny
		}
		return ExitCodeAllow
	}

	// All other states (Initial, empty, Expired, Invalid, etc.) execute constant-time PBKDF2 password verification.
	if !domain.VerifyUsersConstantTime(username, password, users, now) {
		return ExitCodeDeny
	}

	validUsers := buildValidUserSet(users)

	// Reconnect attempts carry UV_RECONNECT=1: reject if admin-kicked or superseded by a newer login.
	// When allowed, still record the new server-generated session_id and run single-session eviction so
	// a client-spoofed UV_RECONNECT=1 can never suppress auth-evict or bypass token session tracking.
	if env.UVReconnect == "1" {
		if !checkLedgerContinuation(ledger, username, env.UVSession, env.SessionID, "", duplicateCN, env.AuthFailedReasonFile) {
			return ExitCodeDeny
		}
		if shouldTrackLedger {
			// Fail closed if recording the active session ledger fails or revocation epoch changed.
			if err := ledger.RecordFreshLoginWithEpoch(username, env.UVSession, serverTokenSess, duplicateCN, validUsers, preRevocationEpoch, hasPreEpoch); err != nil {
				if errors.Is(err, infra.ErrRevocationEpochMismatch) {
					writeAuthFailedReason(env.AuthFailedReasonFile, infra.KickReasonAdminKick)
				}
				return ExitCodeDeny
			}
		}
	} else {
		// Fresh login: update active session ledger (clearing any prior kicked flag and superseding older sessions).
		if shouldTrackLedger {
			if err := ledger.RecordFreshLoginWithEpoch(username, env.UVSession, serverTokenSess, duplicateCN, validUsers, preRevocationEpoch, hasPreEpoch); err != nil {
				if errors.Is(err, infra.ErrRevocationEpochMismatch) {
					writeAuthFailedReason(env.AuthFailedReasonFile, infra.KickReasonAdminKick)
				}
				return ExitCodeDeny
			}
		}
	}

	// When duplicate-cn is disabled and OpenVPN supports deferred auth (auth_control_file is set),
	// spawn detached `auth-evict` and return exit code 2 so OpenVPN's event loop remains unblocked while
	// existing sessions for this user are evicted via `client-kill <CID> HALT,SESSION_REPLACED`.
	if !duplicateCN && env.AuthControlFile != "" && hasCfg && parsedCfg.MgmtPort > 0 {
		selfExeFn := opts.selfExeFn
		if selfExeFn == nil {
			selfExeFn = os.Executable
		}
		spawnFn := opts.spawnEvict
		if spawnFn == nil {
			spawnFn = defaultSpawnEvict
		}
		if selfExe, exeErr := selfExeFn(); exeErr == nil && strings.TrimSpace(selfExe) != "" {
			if realExe, rerr := filepath.EvalSymlinks(selfExe); rerr == nil && realExe != "" {
				selfExe = realExe
			}
			excludeAddr := formatUntrustedRealAddr(env.UntrustedIP, env.UntrustedIP6, env.UntrustedPort)
			if spawnErr := spawnFn(selfExe, dataDir, openVPNDir, username, env.AuthControlFile, excludeAddr); spawnErr == nil {
				return ExitCodeDeferred
			}
		}
	}

	return ExitCodeAllow
}

// Run executes OpenVPN via-file credential verification for:
//   - `enterprise-vpn-server auth-verify --data-dir <data-dir> [--openvpn-dir <openvpn-dir>] <cred-file>`
//   - `enterprise-vpn-server auth-verify [--openvpn-dir <openvpn-dir>] <cred-file>`
func Run(args []string, resolveCSV func() (string, error)) int {
	return runWithOptions(args, resolveCSV, runOptions{})
}

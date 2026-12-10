package infra

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	ActiveSessionsFileName     = "active_sessions.json"
	maxAllowedTokenSessions    = 64
	maxLedgerFileBytes         = 4 * 1024 * 1024
	maxLedgerSessionFieldBytes = 128
	// Keep revoked/deleted-account tombstones longer than max OpenVPN auth-gen-token lifetime (168h = 7d)
	// so other users' logins can never prune a deleted account's tombstone while old tokens remain valid.
	revocationTombstoneRetentionSec = 8 * 24 * 3600

	KickReasonAdminKick       = "ADMIN_KICK"
	KickReasonSessionReplaced = "SESSION_REPLACED"
	MgmtHaltAdminKick         = "HALT," + KickReasonAdminKick
	MgmtHaltSessionReplaced   = "HALT," + KickReasonSessionReplaced
)

// ErrRevocationEpochMismatch is returned when an account's password/kick revocation epoch advanced
// concurrently while a password verification was in flight.
var ErrRevocationEpochMismatch = errors.New("session revocation epoch changed during authentication")

// ActiveSessionRecord tracks the latest authorized login session nonce, server-generated OpenVPN
// token session IDs minted after any kick/password reset, admin kick state, monotonic revocation epoch,
// and revocation floor.
type ActiveSessionRecord struct {
	Session              string   `json:"session"`
	AllowedTokenSessions []string `json:"allowed_token_sessions,omitempty"`
	Kicked               bool     `json:"kicked"`
	UpdatedAt            int64    `json:"updated_at"`
	MinTokenIssuedAt     int64    `json:"min_token_issued_at,omitempty"`
	RevocationEpoch      uint64   `json:"revocation_epoch,omitempty"`
}

// HasAllowedTokenSession reports whether tokenSessionID was minted for a post-kick password login.
func (r ActiveSessionRecord) HasAllowedTokenSession(tokenSessionID string) bool {
	target := strings.TrimSpace(tokenSessionID)
	if target == "" {
		return false
	}
	for _, s := range r.AllowedTokenSessions {
		if s == target {
			return true
		}
	}
	return false
}

// ActiveSessionLedger manages <DataDir>/active_sessions.json with cross-process locking.
type ActiveSessionLedger struct {
	DataDir string
	ACL     ACLManager
	Now     func() time.Time
}

func (l *ActiveSessionLedger) acl() ACLManager {
	if l != nil && l.ACL != nil {
		return l.ACL
	}
	if IsCurrentProcessAdmin() {
		return NewSystemACLManager()
	}
	return &NoopACLManager{}
}

func (l *ActiveSessionLedger) now() time.Time {
	if l != nil && l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

func (l *ActiveSessionLedger) filePath() string {
	return filepath.Join(strings.TrimSpace(l.DataDir), ActiveSessionsFileName)
}

func normalizeLedgerUser(username string) string {
	return strings.ToLower(strings.TrimSpace(username))
}

// BoundLedgerSessionID normalizes an untrusted session identifier (such as client UV_SESSION)
// to at most maxLedgerSessionFieldBytes so a peer cannot bloat active_sessions.json.
func BoundLedgerSessionID(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) <= maxLedgerSessionFieldBytes {
		return s
	}
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (l *ActiveSessionLedger) acquireLock() (func(), error) {
	return acquireDataFileLock(l.DataDir, SessionsLockFileName, "会话账本互斥锁", l.acl())
}

// loadLocked loads active_sessions.json strictly within maxLedgerFileBytes (4 MiB).
// Corrupt JSON or oversized files ALWAYS fail closed (with an actionable path hint) and
// NEVER silently wipe active revocation tombstones to an empty map.
func (l *ActiveSessionLedger) loadLocked() (map[string]ActiveSessionRecord, error) {
	p := l.filePath()
	raw, err := ReadRegularFile(p, maxLedgerFileBytes)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return map[string]ActiveSessionRecord{}, nil
		}
		if errors.Is(err, ErrFileTooLarge) {
			return nil, &EnvironmentError{
				Message: fmt.Sprintf("会话账本 %s 超过 4 MiB 安全上限，已按安全优先拒绝访问；核查后可删除该文件并重启服务以重建账本。", p),
				Cause:   ErrFileTooLarge,
			}
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return map[string]ActiveSessionRecord{}, nil
	}
	var records map[string]ActiveSessionRecord
	if err := json.Unmarshal(raw, &records); err != nil {
		return nil, &EnvironmentError{
			Message: fmt.Sprintf("会话账本 %s 格式损坏，已按安全优先拒绝访问；核查后可删除该文件并重启服务以重建账本：%v", p, err),
			Cause:   err,
		}
	}
	if records == nil {
		records = map[string]ActiveSessionRecord{}
	}
	return records, nil
}

func isActiveRevocationRecord(rec ActiveSessionRecord, nowSec int64) bool {
	if !rec.Kicked && rec.MinTokenIssuedAt == 0 {
		return false
	}
	return rec.UpdatedAt == 0 || nowSec <= 0 || nowSec-rec.UpdatedAt < revocationTombstoneRetentionSec
}

func pruneLedgerToUsers(records map[string]ActiveSessionRecord, validUsers map[string]struct{}, nowSec int64) {
	if len(validUsers) == 0 {
		return
	}
	for k, rec := range records {
		if _, ok := validUsers[k]; ok {
			continue
		}
		// Never prune active revocation tombstones until they exceed the maximum possible
		// OpenVPN auth-gen-token lifetime (168h + 24h margin), so deleting and recreating a
		// username cannot resurrect old tokens after another user logs in.
		if isActiveRevocationRecord(rec, nowSec) {
			continue
		}
		delete(records, k)
	}
}

func evictOldestLedgerKeys(records map[string]ActiveSessionRecord, candidates []string, maxBytes int) ([]byte, error) {
	sort.Slice(candidates, func(i, j int) bool {
		ri, rj := records[candidates[i]], records[candidates[j]]
		if ri.UpdatedAt != rj.UpdatedAt {
			return ri.UpdatedAt < rj.UpdatedAt
		}
		return candidates[i] < candidates[j]
	})
	// Evict in adaptive batches so even tens of thousands of stale entries shrink in O(log N) marshals.
	idx := 0
	for idx < len(candidates) {
		rem := len(candidates) - idx
		batch := rem / 4
		if batch < 1 {
			batch = 1
		}
		for i := 0; i < batch && idx < len(candidates); i++ {
			delete(records, candidates[idx])
			idx++
		}
		raw, err := json.Marshal(records)
		if err != nil {
			return nil, err
		}
		raw = append(raw, '\n')
		if len(raw) <= maxBytes {
			return raw, nil
		}
	}
	raw, err := json.Marshal(records)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func (l *ActiveSessionLedger) saveLocked(records map[string]ActiveSessionRecord, protectKey string, nowSec int64) error {
	if records == nil {
		records = map[string]ActiveSessionRecord{}
	}
	raw, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	// Never write a ledger exceeding maxLedgerFileBytes (which loadLocked would refuse to read),
	// and NEVER evict active revocation tombstones: compact session history and switch to compact
	// JSON, then evict oldest non-revocation records, then expired revocation tombstones. If active
	// revocation tombstones alone still exceed 4 MiB, fail closed rather than dropping revocations.
	if len(raw) > maxLedgerFileBytes {
		for k, rec := range records {
			rec.Session = BoundLedgerSessionID(rec.Session)
			if len(rec.AllowedTokenSessions) > 8 {
				rec.AllowedTokenSessions = rec.AllowedTokenSessions[len(rec.AllowedTokenSessions)-8:]
			}
			for i := range rec.AllowedTokenSessions {
				rec.AllowedTokenSessions[i] = BoundLedgerSessionID(rec.AllowedTokenSessions[i])
			}
			records[k] = rec
		}
		raw, err = json.Marshal(records)
		if err != nil {
			return err
		}
		raw = append(raw, '\n')
	}
	if len(raw) > maxLedgerFileBytes {
		var nonRevoked []string
		for k, rec := range records {
			if k == protectKey {
				continue
			}
			if !rec.Kicked && rec.MinTokenIssuedAt == 0 {
				nonRevoked = append(nonRevoked, k)
			}
		}
		raw, err = evictOldestLedgerKeys(records, nonRevoked, maxLedgerFileBytes)
		if err != nil {
			return err
		}
	}
	if len(raw) > maxLedgerFileBytes {
		var expiredTombstones []string
		for k, rec := range records {
			if k == protectKey {
				continue
			}
			if !isActiveRevocationRecord(rec, nowSec) {
				expiredTombstones = append(expiredTombstones, k)
			}
		}
		raw, err = evictOldestLedgerKeys(records, expiredTombstones, maxLedgerFileBytes)
		if err != nil {
			return err
		}
	}
	if len(raw) > maxLedgerFileBytes {
		return &EnvironmentError{
			Message: fmt.Sprintf("会话账本 %s 中的有效撤销记录超过 4 MiB 安全上限，已按安全优先拒绝写入；核查后可删除该文件并重启服务以重建账本。", l.filePath()),
			Cause:   ErrFileTooLarge,
		}
	}
	return AtomicWriteBytes(l.filePath(), raw, 0o600, func(tmpPath string) error {
		return lockPrivateFileFast(l.acl(), tmpPath)
	})
}

// Check reads the current ledger record for username under the cross-process lock, strictly
// failing closed on oversized or corrupt ledgers.
func (l *ActiveSessionLedger) Check(username string) (ActiveSessionRecord, bool, error) {
	key := normalizeLedgerUser(username)
	if key == "" || strings.TrimSpace(l.DataDir) == "" {
		return ActiveSessionRecord{}, false, nil
	}
	release, err := l.acquireLock()
	if err != nil {
		return ActiveSessionRecord{}, false, err
	}
	defer release()

	records, err := l.loadLocked()
	if err != nil {
		return ActiveSessionRecord{}, false, err
	}
	rec, ok := records[key]
	return rec, ok, nil
}

// RecordFreshLogin updates the active session nonce and server-generated OpenVPN token session ID
// for username, clears any prior kicked flag while preserving MinTokenIssuedAt and RevocationEpoch,
// and prunes expired stale entries not present in validUsers.
func (l *ActiveSessionLedger) RecordFreshLogin(username, sessionID, tokenSessionID string, duplicateCN bool, validUsers map[string]struct{}) error {
	return l.RecordFreshLoginWithEpoch(username, sessionID, tokenSessionID, duplicateCN, validUsers, 0, false)
}

// RecordFreshLoginWithEpoch atomically checks that username's RevocationEpoch has not changed since
// authentication began (preventing a concurrent old-password PBKDF2 login from clearing a password
// reset kick or whitelisting its token) before recording the new session.
func (l *ActiveSessionLedger) RecordFreshLoginWithEpoch(username, sessionID, tokenSessionID string, duplicateCN bool, validUsers map[string]struct{}, expectedEpoch uint64, checkEpoch bool) error {
	key := normalizeLedgerUser(username)
	if key == "" || strings.TrimSpace(l.DataDir) == "" {
		return nil
	}
	release, err := l.acquireLock()
	if err != nil {
		return err
	}
	defer release()

	records, err := l.loadLocked()
	if err != nil {
		return err
	}
	nowSec := l.now().Unix()
	pruneLedgerToUsers(records, validUsers, nowSec)
	prev := records[key]
	if checkEpoch && prev.RevocationEpoch != expectedEpoch {
		return ErrRevocationEpochMismatch
	}
	prevMin := prev.MinTokenIssuedAt
	tokSess := BoundLedgerSessionID(tokenSessionID)
	var allowed []string
	if tokSess != "" {
		if duplicateCN {
			for _, existing := range prev.AllowedTokenSessions {
				if existing != "" && existing != tokSess {
					allowed = append(allowed, existing)
				}
			}
			allowed = append(allowed, tokSess)
			if len(allowed) > maxAllowedTokenSessions {
				allowed = allowed[len(allowed)-maxAllowedTokenSessions:]
			}
		} else {
			allowed = []string{tokSess}
		}
	} else if duplicateCN {
		allowed = append([]string(nil), prev.AllowedTokenSessions...)
	}

	effSession := BoundLedgerSessionID(sessionID)
	if effSession == "" && duplicateCN {
		effSession = BoundLedgerSessionID(prev.Session)
	}
	records[key] = ActiveSessionRecord{
		Session:              effSession,
		AllowedTokenSessions: allowed,
		Kicked:               false,
		UpdatedAt:            nowSec,
		MinTokenIssuedAt:     prevMin,
		RevocationEpoch:      prev.RevocationEpoch,
	}
	return l.saveLocked(records, key, nowSec)
}

// MarkKicked marks username as administrator-kicked, increments RevocationEpoch, clears all
// authorized server token session IDs, and advances MinTokenIssuedAt so pending auto-reconnects,
// in-flight old-password verifications, and pre-rotation tokens are permanently rejected.
func (l *ActiveSessionLedger) MarkKicked(username string, validUsers map[string]struct{}) error {
	key := normalizeLedgerUser(username)
	if key == "" || strings.TrimSpace(l.DataDir) == "" {
		return nil
	}
	release, err := l.acquireLock()
	if err != nil {
		return err
	}
	defer release()

	records, err := l.loadLocked()
	if err != nil {
		return err
	}
	nowSec := l.now().Unix()
	pruneLedgerToUsers(records, validUsers, nowSec)
	rec := records[key]
	rec.Kicked = true
	rec.AllowedTokenSessions = nil
	rec.UpdatedAt = nowSec
	rec.RevocationEpoch++
	if minIssued := nowSec + 1; rec.MinTokenIssuedAt < minIssued {
		rec.MinTokenIssuedAt = minIssued
	}
	records[key] = rec
	return l.saveLocked(records, key, nowSec)
}

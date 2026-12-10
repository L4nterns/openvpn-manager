package infra

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func loadPKIBytesFromDir(t *testing.T, pkiDir string) map[string][]byte {
	t.Helper()
	files := make(map[string][]byte, len(pkiAllFiles))
	for _, name := range pkiAllFiles {
		raw, err := os.ReadFile(filepath.Join(pkiDir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		files[name] = raw
	}
	return files
}

func cloneBytesMap(src map[string][]byte) map[string][]byte {
	dst := make(map[string][]byte, len(src))
	for k, v := range src {
		dst[k] = append([]byte(nil), v...)
	}
	return dst
}

func TestInspectPKIBytesInMemoryValidation(t *testing.T) {
	t.Parallel()

	baseTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store := &PKIStore{
		ACL: &NoopACLManager{},
		Now: func() time.Time { return baseTime },
	}

	// Empty or nil map reports absent PKI cleanly.
	if s := store.InspectPKIBytes(nil); s.Present || s.Valid || s.CADaysLeft != -1 || s.ServerDaysLeft != -1 {
		t.Fatalf("expected absent summary for nil map, got %+v", s)
	}
	if s := store.InspectPKIBytes(map[string][]byte{}); s.Present || s.Valid {
		t.Fatalf("expected absent summary for empty map, got %+v", s)
	}

	// Generate two distinct valid PKI sets to test cross-chain / key mismatch cases.
	pkiDir1 := filepath.Join(t.TempDir(), "pki1")
	pkiDir2 := filepath.Join(t.TempDir(), "pki2")
	if _, err := store.InitPKI(pkiDir1, "", false); err != nil {
		t.Fatalf("InitPKI(1): %v", err)
	}
	if _, err := store.InitPKI(pkiDir2, "", false); err != nil {
		t.Fatalf("InitPKI(2): %v", err)
	}
	valid1 := loadPKIBytesFromDir(t, pkiDir1)
	valid2 := loadPKIBytesFromDir(t, pkiDir2)

	// Valid in-memory PKI matches disk InspectPKI exactly.
	diskSummary := store.InspectPKI(pkiDir1)
	memSummary := store.InspectPKIBytes(valid1)
	if !memSummary.Present || !memSummary.Valid || memSummary != diskSummary {
		t.Fatalf("InspectPKIBytes mismatch with InspectPKI: mem=%+v disk=%+v", memSummary, diskSummary)
	}

	// Missing any single required file fails with incomplete detail.
	for _, missing := range pkiAllFiles {
		partial := cloneBytesMap(valid1)
		delete(partial, missing)
		s := store.InspectPKIBytes(partial)
		if !s.Present || s.Valid || !strings.Contains(s.Detail, missing) {
			t.Fatalf("expected missing %s to fail validation, got %+v", missing, s)
		}
	}

	// Mismatched ca.key / ca.crt fails validation.
	badCAKey := cloneBytesMap(valid1)
	badCAKey["ca.key"] = valid2["ca.key"]
	if s := store.InspectPKIBytes(badCAKey); !s.Present || s.Valid || !strings.Contains(s.Detail, "ca.key") {
		t.Fatalf("expected mismatched ca.key failure, got %+v", s)
	}

	// Mismatched server.key / server.crt fails validation.
	badSrvKey := cloneBytesMap(valid1)
	badSrvKey["server.key"] = valid2["server.key"]
	if s := store.InspectPKIBytes(badSrvKey); !s.Present || s.Valid || !strings.Contains(s.Detail, "server.key") {
		t.Fatalf("expected mismatched server.key failure, got %+v", s)
	}

	// Server cert/key pair signed by a different CA fails chain verification.
	wrongChain := cloneBytesMap(valid1)
	wrongChain["server.crt"] = valid2["server.crt"]
	wrongChain["server.key"] = valid2["server.key"]
	if s := store.InspectPKIBytes(wrongChain); !s.Present || s.Valid || !strings.Contains(s.Detail, "证书链") {
		t.Fatalf("expected cross-CA chain failure, got %+v", s)
	}

	// Corrupted ta.key fails static key validation.
	badTA := cloneBytesMap(valid1)
	badTA["ta.key"] = []byte("not-a-valid-ta-key")
	if s := store.InspectPKIBytes(badTA); !s.Present || s.Valid || !strings.Contains(s.Detail, "ta.key") {
		t.Fatalf("expected invalid ta.key failure, got %+v", s)
	}

	// Non-CA certificate supplied as ca.crt fails IsCA check.
	nonCA := cloneBytesMap(valid1)
	nonCA["ca.crt"] = valid1["server.crt"]
	nonCA["ca.key"] = valid1["server.key"]
	if s := store.InspectPKIBytes(nonCA); !s.Present || s.Valid || !strings.Contains(s.Detail, "CA") {
		t.Fatalf("expected non-CA cert rejection, got %+v", s)
	}

	// Expired cert detected via Now injection.
	expiredStore := &PKIStore{
		ACL: &NoopACLManager{},
		Now: func() time.Time { return baseTime.AddDate(11, 0, 0) },
	}
	if s := expiredStore.InspectPKIBytes(valid1); !s.Present || s.Valid {
		t.Fatalf("expected expired PKI to fail in-memory validation, got %+v", s)
	}
}

func TestInitPKIProducesFiveFilePKIAndExpiredDaysLeftIsNeverZero(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	pkiDir := filepath.Join(root, "pki")
	cfgDir := filepath.Join(root, "config")
	baseTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store := &PKIStore{
		ACL: &NoopACLManager{},
		Now: func() time.Time { return baseTime },
	}

	// 1. InitPKI creates exactly the 5-file PKI (never auth-token.key), and SyncPKIToConfigDir deploys 4 files.
	if _, err := store.InitPKI(pkiDir, "", false); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	pkiEntries, err := os.ReadDir(pkiDir)
	if err != nil {
		t.Fatalf("ReadDir(pki): %v", err)
	}
	if len(pkiEntries) != len(pkiAllFiles) {
		t.Fatalf("expected exactly %d PKI files, got %d", len(pkiAllFiles), len(pkiEntries))
	}
	if _, err := os.Lstat(filepath.Join(pkiDir, "auth-token.key")); !os.IsNotExist(err) {
		t.Fatalf("InitPKI must not generate auth-token.key on disk, stat err=%v", err)
	}
	if err := store.SyncPKIToConfigDir(pkiDir, cfgDir); err != nil {
		t.Fatalf("SyncPKIToConfigDir: %v", err)
	}
	cfgEntries, err := os.ReadDir(cfgDir)
	if err != nil {
		t.Fatalf("ReadDir(config): %v", err)
	}
	if len(cfgEntries) != len(pkiDeployFiles) {
		t.Fatalf("expected exactly %d deployed PKI files (no ca.key or auth-token.key), got %d", len(pkiDeployFiles), len(cfgEntries))
	}
	if _, err := os.Lstat(filepath.Join(cfgDir, "ca.key")); !os.IsNotExist(err) {
		t.Fatalf("SyncPKIToConfigDir must never copy ca.key")
	}
	if _, err := os.Lstat(filepath.Join(cfgDir, "auth-token.key")); !os.IsNotExist(err) {
		t.Fatalf("SyncPKIToConfigDir must never deploy auth-token.key")
	}

	// 2. InspectPKIBytes reports DaysLeft <= -1 for any expired cert (even 1 second expired), NEVER 0,
	//    while <24h remaining still reports 0 with Valid=true.
	validBytes := loadPKIBytesFromDir(t, pkiDir)
	srvCert, err := parseCertPEM(validBytes["server.crt"])
	if err != nil {
		t.Fatalf("parseCertPEM(server.crt): %v", err)
	}
	caCert, err := parseCertPEM(validBytes["ca.crt"])
	if err != nil {
		t.Fatalf("parseCertPEM(ca.crt): %v", err)
	}

	// 1 second before server expiry -> Valid=true, ServerDaysLeft=0.
	justBeforeStore := &PKIStore{
		ACL: &NoopACLManager{},
		Now: func() time.Time { return srvCert.NotAfter.Add(-1 * time.Second) },
	}
	if s := justBeforeStore.InspectPKIBytes(validBytes); !s.Valid || s.ServerDaysLeft != 0 {
		t.Fatalf("1s before expiry: expected Valid=true ServerDaysLeft=0, got %+v", s)
	}

	// Exact expiry instant (rem == 0) -> ServerDaysLeft=-1.
	exactExpiryStore := &PKIStore{
		ACL: &NoopACLManager{},
		Now: func() time.Time { return srvCert.NotAfter },
	}
	if s := exactExpiryStore.InspectPKIBytes(validBytes); s.ServerDaysLeft != -1 {
		t.Fatalf("exact expiry: expected ServerDaysLeft=-1, got %+v", s)
	}

	// 1 second past server expiry -> Valid=false, ServerDaysLeft=-1 (never 0).
	oneSecPastStore := &PKIStore{
		ACL: &NoopACLManager{},
		Now: func() time.Time { return srvCert.NotAfter.Add(1 * time.Second) },
	}
	if s := oneSecPastStore.InspectPKIBytes(validBytes); s.Valid || s.ServerDaysLeft != -1 {
		t.Fatalf("1s past expiry: expected Valid=false ServerDaysLeft=-1, got %+v", s)
	}

	// 25 hours past server expiry -> Valid=false, ServerDaysLeft=-2.
	oneDayPastStore := &PKIStore{
		ACL: &NoopACLManager{},
		Now: func() time.Time { return srvCert.NotAfter.Add(25 * time.Hour) },
	}
	if s := oneDayPastStore.InspectPKIBytes(validBytes); s.Valid || s.ServerDaysLeft != -2 {
		t.Fatalf("25h past expiry: expected Valid=false ServerDaysLeft=-2, got %+v", s)
	}

	// 1 second past CA expiry -> Valid=false, CADaysLeft=-1 (never 0).
	caOneSecPastStore := &PKIStore{
		ACL: &NoopACLManager{},
		Now: func() time.Time { return caCert.NotAfter.Add(1 * time.Second) },
	}
	if s := caOneSecPastStore.InspectPKIBytes(validBytes); s.Valid || s.CADaysLeft != -1 {
		t.Fatalf("1s past CA expiry: expected Valid=false CADaysLeft=-1, got %+v", s)
	}
}

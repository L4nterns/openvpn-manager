//go:build windows

package infra

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"ovpn-manager/internal/version"
)

type scriptableSCM struct {
	mu           sync.Mutex
	existing     *scriptableSCMService
	openErr      error
	created      *scriptableSCMService
	createErr    error
	createCalled int
	createCfg    mgr.Config
}

func (s *scriptableSCM) OpenService(string) (windowsSCMService, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.openErr != nil {
		return nil, s.openErr
	}
	if s.existing == nil {
		return nil, windows.ERROR_SERVICE_DOES_NOT_EXIST
	}
	return s.existing, nil
}

func (s *scriptableSCM) CreateService(_ string, _ string, c mgr.Config, _ ...string) (windowsSCMService, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.createCalled++
	s.createCfg = c
	if s.createErr != nil {
		return nil, s.createErr
	}
	if s.created == nil {
		s.created = &scriptableSCMService{currentState: svc.Stopped}
	}
	return s.created, nil
}

func (s *scriptableSCM) Disconnect() error { return nil }

type scriptableSCMService struct {
	mu                  sync.Mutex
	currentState        svc.State
	querySeq            []svc.Status
	queryIdx            int
	controlFn           func(c svc.Cmd, callNum int) (svc.Status, error)
	controlCalls        int
	startFn             func(callNum int) error
	startCalls          int
	cfg                 mgr.Config
	updateCfgFn         func(cfg mgr.Config, callNum int) error
	updateCfgCalls      int
	updateCfgHist       []mgr.Config
	nonCrashRecoverySet bool
	deleted             bool
	closed              bool
}

func (f *scriptableSCMService) Config() (mgr.Config, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cfg, nil
}

func (f *scriptableSCMService) UpdateConfig(c mgr.Config) error {
	f.mu.Lock()
	f.updateCfgCalls++
	call := f.updateCfgCalls
	fn := f.updateCfgFn
	f.mu.Unlock()
	if fn != nil {
		if err := fn(c, call); err != nil {
			return err
		}
	}
	f.mu.Lock()
	f.cfg = c
	f.updateCfgHist = append(f.updateCfgHist, c)
	f.mu.Unlock()
	return nil
}

func (f *scriptableSCMService) SetRecoveryActions([]mgr.RecoveryAction, uint32) error { return nil }
func (f *scriptableSCMService) SetRecoveryActionsOnNonCrashFailures(flag bool) error {
	f.mu.Lock()
	f.nonCrashRecoverySet = flag
	f.mu.Unlock()
	return nil
}

func (f *scriptableSCMService) Start(...string) error {
	f.mu.Lock()
	f.startCalls++
	call := f.startCalls
	fn := f.startFn
	f.mu.Unlock()
	if fn != nil {
		if err := fn(call); err != nil {
			return err
		}
	}
	f.mu.Lock()
	f.currentState = svc.Running
	f.querySeq = nil
	f.mu.Unlock()
	return nil
}

func (f *scriptableSCMService) Control(c svc.Cmd) (svc.Status, error) {
	f.mu.Lock()
	f.controlCalls++
	call := f.controlCalls
	fn := f.controlFn
	f.mu.Unlock()
	if fn != nil {
		return fn(c, call)
	}
	f.mu.Lock()
	if c == svc.Stop {
		f.currentState = svc.Stopped
		f.querySeq = nil
	}
	st := svc.Status{State: f.currentState}
	f.mu.Unlock()
	return st, nil
}

func (f *scriptableSCMService) Query() (svc.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.querySeq) > 0 {
		idx := f.queryIdx
		f.queryIdx++
		if idx >= len(f.querySeq) {
			st := f.querySeq[len(f.querySeq)-1]
			f.currentState = st.State
			return st, nil
		}
		st := f.querySeq[idx]
		f.currentState = st.State
		return st, nil
	}
	return svc.Status{State: f.currentState}, nil
}

func (f *scriptableSCMService) Delete() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleted = true
	return nil
}

func (f *scriptableSCMService) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func TestWindowsServiceControllerStopHandlesStartPendingAndCannotAcceptCtrl(t *testing.T) {
	t.Parallel()

	// 1. Service in StartPending -> waits for StartPending to clear to Running -> sends Stop -> reaches Stopped.
	{
		var ctrlSawState svc.State
		svcMock := &scriptableSCMService{
			querySeq: []svc.Status{
				{State: svc.StartPending},
				{State: svc.StartPending},
				{State: svc.Running},
			},
		}
		svcMock.controlFn = func(cmd svc.Cmd, _ int) (svc.Status, error) {
			svcMock.mu.Lock()
			ctrlSawState = svcMock.currentState
			svcMock.currentState = svc.Stopped
			svcMock.querySeq = nil
			svcMock.mu.Unlock()
			return svc.Status{State: svc.Stopped}, nil
		}
		ctl := &WindowsServiceController{
			ServiceName:     version.ServiceName,
			openSCMFn:       func() (windowsSCM, error) { return &scriptableSCM{existing: svcMock}, nil },
			pollIntervalDur: 5 * time.Millisecond,
		}
		if err := ctl.Stop(2 * time.Second); err != nil {
			t.Fatalf("Stop() on StartPending->Running failed: %v", err)
		}
		if ctrlSawState != svc.Running || svcMock.controlCalls != 1 {
			t.Fatalf("expected Control(Stop) called once after leaving StartPending (state=%v calls=%d)", ctrlSawState, svcMock.controlCalls)
		}
	}

	// 2. Service returns ERROR_SERVICE_CANNOT_ACCEPT_CTRL twice, then accepts Stop cleanly.
	{
		svcMock := &scriptableSCMService{currentState: svc.Running}
		svcMock.controlFn = func(cmd svc.Cmd, callNum int) (svc.Status, error) {
			if callNum <= 2 {
				return svc.Status{}, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL
			}
			svcMock.mu.Lock()
			svcMock.currentState = svc.Stopped
			svcMock.mu.Unlock()
			return svc.Status{State: svc.Stopped}, nil
		}
		ctl := &WindowsServiceController{
			ServiceName:     version.ServiceName,
			openSCMFn:       func() (windowsSCM, error) { return &scriptableSCM{existing: svcMock}, nil },
			pollIntervalDur: 5 * time.Millisecond,
		}
		if err := ctl.Stop(2 * time.Second); err != nil {
			t.Fatalf("Stop() should retry ERROR_SERVICE_CANNOT_ACCEPT_CTRL, got: %v", err)
		}
		if svcMock.controlCalls != 3 {
			t.Fatalf("expected 3 Control(Stop) attempts, got %d", svcMock.controlCalls)
		}
	}

	// 3. Fatal Control(Stop) error (ERROR_ACCESS_DENIED) is surfaced immediately, never swallowed.
	{
		svcMock := &scriptableSCMService{currentState: svc.Running}
		svcMock.controlFn = func(svc.Cmd, int) (svc.Status, error) {
			return svc.Status{}, windows.ERROR_ACCESS_DENIED
		}
		ctl := &WindowsServiceController{
			ServiceName:     version.ServiceName,
			openSCMFn:       func() (windowsSCM, error) { return &scriptableSCM{existing: svcMock}, nil },
			pollIntervalDur: 5 * time.Millisecond,
		}
		err := ctl.Stop(2 * time.Second)
		if err == nil || !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Fatalf("expected ERROR_ACCESS_DENIED surfaced from Stop(), got %v", err)
		}
	}
}

func TestWindowsServiceControllerInstallUpgradeRollbackAndWasRunning(t *testing.T) {
	t.Parallel()

	setupFiles := func(t *testing.T, oldExeBytes, newExeBytes string) (selfExe, dstExe string, paths RuntimePaths) {
		t.Helper()
		root := t.TempDir()
		selfExe = filepath.Join(root, "src", "enterprise-vpn-server.exe")
		binDir := filepath.Join(root, "EnterpriseVPN", "bin")
		dstExe = filepath.Join(binDir, "enterprise-vpn-server.exe")
		if err := os.MkdirAll(filepath.Dir(selfExe), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(selfExe, []byte(newExeBytes), 0o700); err != nil {
			t.Fatal(err)
		}
		if oldExeBytes != "" {
			if err := os.MkdirAll(binDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dstExe, []byte(oldExeBytes), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		paths = RuntimePaths{
			DataDir:    filepath.Join(root, "EnterpriseVPN", "server"),
			ServiceExe: dstExe,
		}
		return selfExe, dstExe, paths
	}

	// 1. Upgrading a running (StartPending -> Running) service stops it, stages new binary, updates config,
	//    restarts service (wasRunning=true), and leaves zero .bak-* files.
	{
		selfExe, dstExe, paths := setupFiles(t, "old-v1", "new-v2")
		svcMock := &scriptableSCMService{
			cfg: mgr.Config{BinaryPathName: `"` + dstExe + `" old-args`},
			querySeq: []svc.Status{
				{State: svc.StartPending},
				{State: svc.Running},
			},
		}
		ctl := &WindowsServiceController{
			ServiceName:     version.ServiceName,
			Paths:           paths,
			SelfExePath:     selfExe,
			ACL:             &NoopACLManager{},
			isAdminFn:       func() bool { return true },
			openSCMFn:       func() (windowsSCM, error) { return &scriptableSCM{existing: svcMock}, nil },
			pollIntervalDur: 5 * time.Millisecond,
		}
		if _, err := ctl.Install(); err != nil {
			t.Fatalf("Install() upgrade failed: %v", err)
		}
		got, err := os.ReadFile(dstExe)
		if err != nil || string(got) != "new-v2" {
			t.Fatalf("dstExe = %q err=%v, want new-v2", string(got), err)
		}
		if svcMock.controlCalls != 1 || svcMock.startCalls != 1 || svcMock.currentState != svc.Running {
			t.Fatalf("expected running service stopped then restarted: ctrl=%d start=%d state=%v", svcMock.controlCalls, svcMock.startCalls, svcMock.currentState)
		}
		entries, _ := os.ReadDir(filepath.Dir(dstExe))
		for _, e := range entries {
			if strings.Contains(e.Name(), ".bak-") {
				t.Fatalf("unexpected leftover backup binary after commit: %s", e.Name())
			}
		}
	}

	// 2. Upgrade failure during UpdateConfig rolls back dstExe to old-v1, cleans .bak-*, and restarts service!
	{
		selfExe, dstExe, paths := setupFiles(t, "old-v1", "new-v2")
		svcMock := &scriptableSCMService{
			currentState: svc.Running,
			cfg:          mgr.Config{BinaryPathName: `"` + dstExe + `" old-args`},
			updateCfgFn: func(mgr.Config, int) error {
				return errors.New("injected UpdateConfig failure")
			},
		}
		ctl := &WindowsServiceController{
			ServiceName:     version.ServiceName,
			Paths:           paths,
			SelfExePath:     selfExe,
			ACL:             &NoopACLManager{},
			isAdminFn:       func() bool { return true },
			openSCMFn:       func() (windowsSCM, error) { return &scriptableSCM{existing: svcMock}, nil },
			pollIntervalDur: 5 * time.Millisecond,
		}
		if _, err := ctl.Install(); err == nil {
			t.Fatal("expected Install() to fail on UpdateConfig error")
		}
		got, err := os.ReadFile(dstExe)
		if err != nil || string(got) != "old-v1" {
			t.Fatalf("expected dstExe rolled back to old-v1, got=%q err=%v", string(got), err)
		}
		if svcMock.startCalls != 1 || svcMock.currentState != svc.Running {
			t.Fatalf("expected previously running service restarted on rollback: startCalls=%d state=%v", svcMock.startCalls, svcMock.currentState)
		}
		entries, _ := os.ReadDir(filepath.Dir(dstExe))
		for _, e := range entries {
			if strings.Contains(e.Name(), ".bak-") {
				t.Fatalf("unexpected leftover backup binary after rollback: %s", e.Name())
			}
		}
	}

	// 3. Post-update Start() fails -> reverts SCM config, restores old-v1, and calls recovery Start().
	{
		selfExe, dstExe, paths := setupFiles(t, "old-v1", "new-v2")
		origBinPath := `"` + dstExe + `" service run --data-dir "C:\old"`
		svcMock := &scriptableSCMService{
			currentState: svc.Running,
			cfg:          mgr.Config{BinaryPathName: origBinPath},
			startFn: func(callNum int) error {
				if callNum == 1 {
					return errors.New("new binary crashed on startup")
				}
				return nil
			},
		}
		ctl := &WindowsServiceController{
			ServiceName:     version.ServiceName,
			Paths:           paths,
			SelfExePath:     selfExe,
			ACL:             &NoopACLManager{},
			isAdminFn:       func() bool { return true },
			openSCMFn:       func() (windowsSCM, error) { return &scriptableSCM{existing: svcMock}, nil },
			pollIntervalDur: 5 * time.Millisecond,
		}
		if _, err := ctl.Install(); err == nil {
			t.Fatal("expected Install() to fail when new binary fails to start")
		}
		got, err := os.ReadFile(dstExe)
		if err != nil || string(got) != "old-v1" {
			t.Fatalf("expected dstExe restored to old-v1 on restart rollback, got=%q err=%v", string(got), err)
		}
		if svcMock.cfg.BinaryPathName != origBinPath {
			t.Fatalf("expected SCM config rolled back to %q, got %q", origBinPath, svcMock.cfg.BinaryPathName)
		}
		if svcMock.startCalls != 2 || svcMock.currentState != svc.Running {
			t.Fatalf("expected recovery start after rollback: startCalls=%d state=%v", svcMock.startCalls, svcMock.currentState)
		}
	}

	// 4. Fatal existing.Control(svc.Stop) error in Install() is NOT silently discarded and leaves dstExe untouched.
	{
		selfExe, dstExe, paths := setupFiles(t, "old-v1", "new-v2")
		svcMock := &scriptableSCMService{
			currentState: svc.Running,
			controlFn: func(svc.Cmd, int) (svc.Status, error) {
				return svc.Status{}, windows.ERROR_ACCESS_DENIED
			},
		}
		ctl := &WindowsServiceController{
			ServiceName:     version.ServiceName,
			Paths:           paths,
			SelfExePath:     selfExe,
			ACL:             &NoopACLManager{},
			isAdminFn:       func() bool { return true },
			openSCMFn:       func() (windowsSCM, error) { return &scriptableSCM{existing: svcMock}, nil },
			pollIntervalDur: 5 * time.Millisecond,
		}
		err := func() error { _, e := ctl.Install(); return e }()
		if err == nil || !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Fatalf("expected Control(Stop) error propagated from Install(), got %v", err)
		}
		got, rerr := os.ReadFile(dstExe)
		if rerr != nil || string(got) != "old-v1" {
			t.Fatalf("expected dstExe untouched when stop fails, got=%q err=%v", string(got), rerr)
		}
	}

	// 5. Fresh install (service did not exist) creates service, stages binary, and does NOT auto-start it.
	{
		selfExe, dstExe, paths := setupFiles(t, "", "fresh-v1")
		scm := &scriptableSCM{openErr: windows.ERROR_SERVICE_DOES_NOT_EXIST}
		ctl := &WindowsServiceController{
			ServiceName:     version.ServiceName,
			Paths:           paths,
			SelfExePath:     selfExe,
			ACL:             &NoopACLManager{},
			isAdminFn:       func() bool { return true },
			openSCMFn:       func() (windowsSCM, error) { return scm, nil },
			pollIntervalDur: 5 * time.Millisecond,
		}
		if _, err := ctl.Install(); err != nil {
			t.Fatalf("fresh Install() failed: %v", err)
		}
		if scm.createCalled != 1 || scm.created == nil || scm.created.startCalls != 0 {
			t.Fatalf("expected fresh CreateService without Start: createCalled=%d created=%+v", scm.createCalled, scm.created)
		}
		got, err := os.ReadFile(dstExe)
		if err != nil || string(got) != "fresh-v1" {
			t.Fatalf("expected dstExe staged as fresh-v1, got=%q err=%v", string(got), err)
		}
	}
}

type orderTrackingACL struct {
	NoopACLManager
	onLockPrivateFile func(path string) error
}

func (a *orderTrackingACL) LockPrivateFile(file string) error {
	if a.onLockPrivateFile != nil {
		return a.onLockPrivateFile(file)
	}
	return nil
}

func TestWindowsServiceControllerInstallStartTimeoutStopsServiceBeforeRestoringBackup(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	selfExe := filepath.Join(root, "src", "enterprise-vpn-server.exe")
	binDir := filepath.Join(root, "EnterpriseVPN", "bin")
	dstExe := filepath.Join(binDir, "enterprise-vpn-server.exe")
	if err := os.MkdirAll(filepath.Dir(selfExe), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(selfExe, []byte("new-v2-stuck"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dstExe, []byte("old-v1-good"), 0o700); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var events []string
	record := func(ev string) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	}

	// Simulate: initial Running -> initial Stop -> Start #1 leaves service stuck in StartPending
	// until timeout -> rollback MUST call stopServiceHandle (Control(Stop) -> Stopped) BEFORE
	// AtomicCopyFile restores old-v1-good, then delete .bak-*, then recovery Start #2 -> Running!
	startTimeoutSvc := &startTimeoutRollbackSCMService{
		cfg:    mgr.Config{BinaryPathName: `"` + dstExe + `" old-args`},
		state:  svc.Running,
		record: record,
	}

	lockCall := 0
	acl := &orderTrackingACL{
		onLockPrivateFile: func(tmpPath string) error {
			lockCall++
			switch lockCall {
			case 1:
				record("backup-write")
			case 2:
				record("stage-new")
			case 3:
				record("restore-backup")
			}
			return nil
		},
	}

	ctl := &WindowsServiceController{
		ServiceName:         version.ServiceName,
		Paths:               RuntimePaths{DataDir: filepath.Join(root, "EnterpriseVPN", "server"), ServiceExe: dstExe},
		SelfExePath:         selfExe,
		ACL:                 acl,
		isAdminFn:           func() bool { return true },
		openSCMFn:           func() (windowsSCM, error) { return &singleServiceSCM{svc: startTimeoutSvc}, nil },
		pollIntervalDur:     5 * time.Millisecond,
		installOpTimeoutDur: 30 * time.Millisecond,
	}

	if _, err := ctl.Install(); err == nil {
		t.Fatal("expected Install() to fail on post-update Start timeout")
	}

	gotBytes, err := os.ReadFile(dstExe)
	if err != nil || string(gotBytes) != "old-v1-good" {
		t.Fatalf("expected dstExe rolled back to old-v1-good, got=%q err=%v", string(gotBytes), err)
	}
	entries, _ := os.ReadDir(binDir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".bak-") {
			t.Fatalf("expected backup removed after successful restore, found %s", e.Name())
		}
	}

	joined := strings.Join(events, " -> ")
	idxStart1 := strings.Index(joined, "start-1")
	idxStop2 := strings.Index(joined, "stop-2")
	idxRestore := strings.Index(joined, "restore-backup")
	idxStart2 := strings.Index(joined, "start-2")
	if idxStart1 < 0 || idxStop2 < 0 || idxRestore < 0 || idxStart2 < 0 ||
		!(idxStart1 < idxStop2 && idxStop2 < idxRestore && idxRestore < idxStart2) {
		t.Fatalf("expected strict order start-1 < stop-2 < restore-backup < start-2, got: %s", joined)
	}

	// Also verify backupExe is PRESERVED (not deleted) if AtomicCopyFile restore fails!
	root2 := t.TempDir()
	self2 := filepath.Join(root2, "src", "enterprise-vpn-server.exe")
	bin2 := filepath.Join(root2, "EnterpriseVPN", "bin")
	dst2 := filepath.Join(bin2, "enterprise-vpn-server.exe")
	_ = os.MkdirAll(filepath.Dir(self2), 0o700)
	_ = os.MkdirAll(bin2, 0o700)
	_ = os.WriteFile(self2, []byte("new-v2"), 0o700)
	_ = os.WriteFile(dst2, []byte("old-v1"), 0o700)

	lockCall2 := 0
	aclFailRestore := &orderTrackingACL{
		onLockPrivateFile: func(string) error {
			lockCall2++
			if lockCall2 == 3 {
				return errors.New("injected restore failure")
			}
			return nil
		},
	}
	svc2 := &startTimeoutRollbackSCMService{
		cfg:    mgr.Config{BinaryPathName: `"` + dst2 + `" old-args`},
		state:  svc.Running,
		record: func(string) {},
	}
	ctl2 := &WindowsServiceController{
		ServiceName:         version.ServiceName,
		Paths:               RuntimePaths{DataDir: filepath.Join(root2, "EnterpriseVPN", "server"), ServiceExe: dst2},
		SelfExePath:         self2,
		ACL:                 aclFailRestore,
		isAdminFn:           func() bool { return true },
		openSCMFn:           func() (windowsSCM, error) { return &singleServiceSCM{svc: svc2}, nil },
		pollIntervalDur:     5 * time.Millisecond,
		installOpTimeoutDur: 30 * time.Millisecond,
	}
	if _, err := ctl2.Install(); err == nil {
		t.Fatal("expected Install() to fail")
	}
	entries2, _ := os.ReadDir(bin2)
	foundBackup := false
	for _, e := range entries2 {
		if strings.Contains(e.Name(), ".bak-") {
			foundBackup = true
		}
	}
	if !foundBackup {
		t.Fatal("backupExe MUST be preserved on disk when restore AtomicCopyFile fails")
	}
}

type singleServiceSCM struct {
	svc windowsSCMService
}

func (s *singleServiceSCM) OpenService(string) (windowsSCMService, error) { return s.svc, nil }
func (s *singleServiceSCM) CreateService(string, string, mgr.Config, ...string) (windowsSCMService, error) {
	return s.svc, nil
}
func (s *singleServiceSCM) Disconnect() error { return nil }

type startTimeoutRollbackSCMService struct {
	mu         sync.Mutex
	cfg        mgr.Config
	state      svc.State
	startCalls int
	stopCalls  int
	record     func(string)
}

func (s *startTimeoutRollbackSCMService) Config() (mgr.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg, nil
}
func (s *startTimeoutRollbackSCMService) UpdateConfig(c mgr.Config) error {
	s.mu.Lock()
	s.cfg = c
	s.mu.Unlock()
	return nil
}
func (s *startTimeoutRollbackSCMService) SetRecoveryActions([]mgr.RecoveryAction, uint32) error {
	return nil
}
func (s *startTimeoutRollbackSCMService) SetRecoveryActionsOnNonCrashFailures(bool) error {
	return nil
}
func (s *startTimeoutRollbackSCMService) Start(...string) error {
	s.mu.Lock()
	s.startCalls++
	n := s.startCalls
	// On first start, simulate a service process that spawned (leaving the service active
	// and locking dstExe) while Start() fails/times out, so rollback MUST stop it first.
	s.state = svc.Running
	s.mu.Unlock()
	if n == 1 {
		s.record("start-1")
		return errors.New("simulated post-update start timeout with live process")
	}
	s.record("start-2")
	return nil
}
func (s *startTimeoutRollbackSCMService) Control(c svc.Cmd) (svc.Status, error) {
	s.mu.Lock()
	s.stopCalls++
	n := s.stopCalls
	if c == svc.Stop {
		s.state = svc.Stopped
	}
	st := svc.Status{State: s.state}
	s.mu.Unlock()
	s.record("stop-" + string(rune('0'+n)))
	return st, nil
}
func (s *startTimeoutRollbackSCMService) Query() (svc.Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return svc.Status{State: s.state}, nil
}
func (s *startTimeoutRollbackSCMService) Delete() error { return nil }
func (s *startTimeoutRollbackSCMService) Close() error  { return nil }

func TestWindowsServiceControllerInstallUpgradePreservesAutoStart(t *testing.T) {
	t.Parallel()

	for _, startType := range []uint32{mgr.StartManual, mgr.StartDisabled, mgr.StartAutomatic} {
		root := t.TempDir()
		selfExe := filepath.Join(root, "src", "enterprise-vpn-server.exe")
		binDir := filepath.Join(root, "EnterpriseVPN", "bin")
		dstExe := filepath.Join(binDir, "enterprise-vpn-server.exe")
		if err := os.MkdirAll(filepath.Dir(selfExe), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(binDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(selfExe, []byte("new-v2"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dstExe, []byte("old-v1"), 0o700); err != nil {
			t.Fatal(err)
		}

		svcMock := &scriptableSCMService{
			currentState: svc.Stopped,
			cfg: mgr.Config{
				ServiceType:    windows.SERVICE_WIN32_OWN_PROCESS,
				StartType:      startType,
				BinaryPathName: `"` + dstExe + `" old-args`,
			},
		}
		ctl := &WindowsServiceController{
			ServiceName:     version.ServiceName,
			Paths:           RuntimePaths{DataDir: filepath.Join(root, "EnterpriseVPN", "server"), ServiceExe: dstExe},
			SelfExePath:     selfExe,
			ACL:             &NoopACLManager{},
			isAdminFn:       func() bool { return true },
			openSCMFn:       func() (windowsSCM, error) { return &scriptableSCM{existing: svcMock}, nil },
			pollIntervalDur: 5 * time.Millisecond,
		}
		if _, err := ctl.Install(); err != nil {
			t.Fatalf("Install(upgrade startType=%d) failed: %v", startType, err)
		}
		if svcMock.cfg.StartType != startType {
			t.Fatalf("upgrade overwrote StartType: got=%d want=%d", svcMock.cfg.StartType, startType)
		}
	}
}

func TestWindowsServerSupervisorStartupTimeoutFailsClosed(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	binDir := filepath.Join(root, "bin")
	for _, d := range []string{cfgDir, logDir, binDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ovpnExe := filepath.Join(binDir, "openvpn.exe")
	_ = os.WriteFile(ovpnExe, []byte("stub"), 0o700)
	_ = os.WriteFile(filepath.Join(cfgDir, "server.ovpn"), []byte("port 1194\n"), 0o600)
	paths := RuntimePaths{DataDir: dataDir, ConfigDir: cfgDir, LogDir: logDir, BinDir: binDir, OpenVPNExe: ovpnExe, OpenVPNInstalled: true}

	child := newFakeSupervisedChild("waiting for bind")
	var diagMsgs []string
	gracefulStopped := false
	sup := &serverSupervisor{
		startupProbeTimeout: 40 * time.Millisecond,
		startupPollInterval: 10 * time.Millisecond,
		stopGraceTimeout:    50 * time.Millisecond,
		resolvePaths:        func() RuntimePaths { return paths },
		ensureAdapter:       func(RuntimePaths) error { return nil },
		startChild:          func(RuntimePaths) (supervisedChild, error) { return child, nil },
		probeReady:          func(RuntimePaths) bool { return false },
		gracefulStop: func(_ RuntimePaths, c supervisedChild) {
			gracefulStopped = true
			if fc, ok := c.(*fakeSupervisedChild); ok {
				fc.finish(nil)
			}
		},
		logDiag: func(_ RuntimePaths, msg string) { diagMsgs = append(diagMsgs, msg) },
	}

	reqCh := make(chan svc.ChangeRequest, 4)
	statusCh := make(chan svc.Status, 16)
	_, code := sup.Execute(nil, reqCh, statusCh)
	if code != uint32(windows.ERROR_TIMEOUT) {
		t.Fatalf("expected ERROR_TIMEOUT on startup probe timeout, got %d", code)
	}
	if !gracefulStopped {
		t.Fatal("expected hung child stopped when startup probe deadline expires")
	}
	close(statusCh)
	sawStopped := false
	for st := range statusCh {
		if st.State == svc.Running {
			t.Fatal("supervisor MUST NOT report svc.Running when startup probe times out")
		}
		if st.State == svc.Stopped {
			sawStopped = true
		}
	}
	if !sawStopped {
		t.Fatal("expected svc.Stopped reported on startup probe timeout")
	}
	if len(diagMsgs) == 0 || !strings.Contains(strings.Join(diagMsgs, "\n"), "启动超时") {
		t.Fatalf("expected startup timeout diagnostic log, got %v", diagMsgs)
	}
}

func TestAppendServiceDiagnosticLogWithACLLocksNewAndRotatedAndAppends(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	logPath := filepath.Join(dir, "server.log")

	var aclTargets []string
	aclHook := func(p string) error {
		aclTargets = append(aclTargets, p)
		return nil
	}

	// 1. Fresh creation MUST invoke aclHook on logPath.
	appendServiceDiagnosticLogWithACL(logPath, "first diagnostic line", aclHook)
	if len(aclTargets) != 1 || !sameWindowsPath(aclTargets[0], logPath) {
		t.Fatalf("expected aclHook called once on newly created server.log, got %v", aclTargets)
	}

	// 2. Appending to existing small file preserves first line and appends second line cleanly.
	aclTargets = nil
	appendServiceDiagnosticLogWithACL(logPath, "second diagnostic line", aclHook)
	if len(aclTargets) != 0 {
		t.Fatalf("expected no redundant aclHook on small existing file append, got %v", aclTargets)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "first diagnostic line") || !strings.Contains(string(raw), "second diagnostic line") {
		t.Fatalf("expected both lines appended in order, got:\n%s", string(raw))
	}

	// 3. Oversized file rotation invokes aclHook on both rotated backup and active logPath.
	f, err := os.OpenFile(logPath, os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(DefaultMaxLogFileBytes + 2048); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	aclTargets = nil
	appendServiceDiagnosticLogWithACL(logPath, "post-rotation line", aclHook)
	lockedLog := false
	for _, target := range aclTargets {
		if sameWindowsPath(target, logPath) {
			lockedLog = true
		}
	}
	if !lockedLog {
		t.Fatalf("expected aclHook invoked on logPath after rotation, got %v", aclTargets)
	}
	postRaw, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(postRaw), "post-rotation line") {
		t.Fatalf("expected post-rotation diagnostic line written, got=%q err=%v", string(postRaw), err)
	}

	// 4. Directory at logPath is rejected cleanly without panic or overwrite.
	dirTarget := filepath.Join(dir, "dir-as-log")
	if err := os.MkdirAll(dirTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	appendServiceDiagnosticLogWithACL(dirTarget, "must not write", aclHook)
}

func TestWindowsServiceControllerInstallSetsTcpipAndNonCrashRecovery(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	selfExe := filepath.Join(root, "src.exe")
	dstExe := filepath.Join(root, "EnterpriseVPN", "bin", "enterprise-vpn-server.exe")
	if err := os.WriteFile(selfExe, []byte("exe-bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	paths := RuntimePaths{
		DataDir:    filepath.Join(root, "EnterpriseVPN", "server"),
		ServiceExe: dstExe,
	}

	// 1. Fresh Install sets Dependencies=["Tcpip"] and SetRecoveryActionsOnNonCrashFailures(true).
	scmFresh := &scriptableSCM{}
	ctlFresh := &WindowsServiceController{
		ServiceName:     version.ServiceName,
		Paths:           paths,
		SelfExePath:     selfExe,
		ACL:             &NoopACLManager{},
		isAdminFn:       func() bool { return true },
		openSCMFn:       func() (windowsSCM, error) { return scmFresh, nil },
		pollIntervalDur: 5 * time.Millisecond,
	}
	if _, err := ctlFresh.Install(); err != nil {
		t.Fatalf("fresh Install failed: %v", err)
	}
	if len(scmFresh.createCfg.Dependencies) != 1 || scmFresh.createCfg.Dependencies[0] != "Tcpip" {
		t.Fatalf("expected fresh Install Dependencies=[Tcpip], got %v", scmFresh.createCfg.Dependencies)
	}
	if scmFresh.created == nil || !scmFresh.created.nonCrashRecoverySet {
		t.Fatal("expected SetRecoveryActionsOnNonCrashFailures(true) called on fresh Install")
	}

	// 2. Upgrade Install preserves existing dependencies while ensuring Tcpip and sets non-crash recovery.
	existing := &scriptableSCMService{
		currentState: svc.Stopped,
		cfg: mgr.Config{
			StartType:    mgr.StartManual,
			Dependencies: []string{"EventLog"},
		},
	}
	scmUp := &scriptableSCM{existing: existing}
	ctlUp := &WindowsServiceController{
		ServiceName:     version.ServiceName,
		Paths:           paths,
		SelfExePath:     selfExe,
		ACL:             &NoopACLManager{},
		isAdminFn:       func() bool { return true },
		openSCMFn:       func() (windowsSCM, error) { return scmUp, nil },
		pollIntervalDur: 5 * time.Millisecond,
	}
	if _, err := ctlUp.Install(); err != nil {
		t.Fatalf("upgrade Install failed: %v", err)
	}
	hasEventLog, hasTcpip := false, false
	for _, d := range existing.cfg.Dependencies {
		if d == "EventLog" {
			hasEventLog = true
		}
		if d == "Tcpip" {
			hasTcpip = true
		}
	}
	if !hasEventLog || !hasTcpip {
		t.Fatalf("expected upgrade Dependencies to contain EventLog and Tcpip, got %v", existing.cfg.Dependencies)
	}
	if !existing.nonCrashRecoverySet {
		t.Fatal("expected SetRecoveryActionsOnNonCrashFailures(true) called on upgrade Install")
	}
}

func TestWindowsServerSupervisorCertRollbackFreshEarlyOutputAndRateLimits(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	binDir := filepath.Join(root, "bin")
	for _, d := range []string{cfgDir, logDir, binDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ovpnExe := filepath.Join(binDir, "openvpn.exe")
	_ = os.WriteFile(ovpnExe, []byte("stub"), 0o600)
	_ = os.WriteFile(filepath.Join(cfgDir, "server.ovpn"), []byte("port 1194\n"), 0o600)

	paths := RuntimePaths{
		DataDir:    dataDir,
		ConfigDir:  cfgDir,
		LogDir:     logDir,
		OpenVPNExe: ovpnExe,
	}
	if err := os.WriteFile(paths.ServerLog(), bytes.Repeat([]byte("X"), 256), 0o600); err != nil {
		t.Fatal(err)
	}

	var (
		mu               sync.Mutex
		curNow           = time.Date(2026, 6, 1, 3, 30, 0, 0, time.Local)
		startCount       int
		rolledBackDir    string
		renewTriggered   bool
		postRenewCrashed bool
		sweepAges        []time.Duration
		diags            []string
		children         []*fakeSupervisedChild
	)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curNow
	}

	sv := &serverSupervisor{
		startupProbeTimeout: 500 * time.Millisecond,
		startupPollInterval: 5 * time.Millisecond,
		stopGraceTimeout:    100 * time.Millisecond,
		logRotateInterval:   20 * time.Millisecond,
		certCheckInterval:   20 * time.Millisecond,
		maxLogBytes:         128,
		now:                 nowFn,
		resolvePaths:        func() RuntimePaths { return paths },
		ensureAdapter:       func(RuntimePaths) error { return nil },
		probeReady:          func(RuntimePaths) bool { return true },
		sweepTmp: func(_ string, maxAge time.Duration) {
			mu.Lock()
			sweepAges = append(sweepAges, maxAge)
			mu.Unlock()
		},
		rotateLogErr: func(RuntimePaths, bool) error {
			return errors.New("disk-full-rotate-err")
		},
		autoRenewPolicy: func(RuntimePaths) (AutoRenewResult, error) {
			mu.Lock()
			defer mu.Unlock()
			res := AutoRenewResult{
				CAWarning: "警告：CA 根证书将于 2026-07-01 到期（剩余 30 天）",
			}
			// Trigger renewal once on the first periodic cert ticker check (after child 1 is running).
			if startCount >= 1 && !renewTriggered {
				renewTriggered = true
				res.Renewed = true
				res.Detail = "测试触发服务端证书自动续签"
				res.BackupDir = filepath.Join(dataDir, "backup", "pki-renew-test")
			}
			return res, nil
		},
		rollbackCert: func(_, _, backupDir string) error {
			mu.Lock()
			rolledBackDir = backupDir
			mu.Unlock()
			return nil
		},
		logDiag: func(_ RuntimePaths, msg string) {
			mu.Lock()
			diags = append(diags, msg)
			mu.Unlock()
		},
		gracefulStop: func(_ RuntimePaths, c supervisedChild) {
			if fc, ok := c.(*fakeSupervisedChild); ok {
				fc.finish(nil)
			}
		},
		startChild: func(RuntimePaths) (supervisedChild, error) {
			mu.Lock()
			startCount++
			n := startCount
			shouldCrashPostRenew := renewTriggered && !postRenewCrashed
			if shouldCrashPostRenew {
				postRenewCrashed = true
			}
			mu.Unlock()
			switch {
			case n == 1:
				fc := newFakeSupervisedChild("OLD-CHILD-STALE-OUTPUT")
				mu.Lock()
				children = append(children, fc)
				mu.Unlock()
				return fc, nil
			case shouldCrashPostRenew:
				// Post-renewal child crashes immediately with its own distinct output.
				fc := newFakeSupervisedChild("NEW-CHILD-CERT-CRASH")
				fc.finish(errors.New("exit status 1"))
				mu.Lock()
				children = append(children, fc)
				mu.Unlock()
				return fc, nil
			default:
				// Rolled-back / restarted child starts cleanly.
				fc := newFakeSupervisedChild("ROLLBACK-CHILD-OK")
				mu.Lock()
				children = append(children, fc)
				mu.Unlock()
				return fc, nil
			}
		},
	}

	reqCh := make(chan svc.ChangeRequest, 4)
	statusCh := make(chan svc.Status, 16)
	doneCh := make(chan uint32, 1)
	go func() {
		_, code := sv.Execute(nil, reqCh, statusCh)
		doneCh <- code
	}()

	// Wait until cert rollback recovery completes and at least one periodic tmp sweep runs.
	waitDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDeadline) {
		mu.Lock()
		ready := rolledBackDir != "" && postRenewCrashed && startCount >= 3 && len(sweepAges) >= 2
		mu.Unlock()
		if ready {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Advance clock by 24h+1m (03:31 local: still inside 03:00-05:00 window, past 24h CA & 1h rotate cooldown).
	mu.Lock()
	curNow = curNow.Add(24*time.Hour + time.Minute)
	mu.Unlock()
	secondDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(secondDeadline) {
		mu.Lock()
		joinedNow := strings.Join(diags, "\n")
		gotBoth := strings.Count(joinedNow, "CA 根证书将于") >= 2 && strings.Count(joinedNow, "disk-full-rotate-err") >= 2
		mu.Unlock()
		if gotBoth {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	reqCh <- svc.ChangeRequest{Cmd: svc.Stop}
	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for supervisor stop")
	}

	mu.Lock()
	defer mu.Unlock()
	if rolledBackDir != filepath.Join(dataDir, "backup", "pki-renew-test") {
		t.Fatalf("expected rollbackCert called with backupDir, got %q", rolledBackDir)
	}
	if startCount < 3 {
		t.Fatalf("expected 3 startChild calls (initial + failed reload + rollback recovery), got %d", startCount)
	}
	joined := strings.Join(diags, "\n")
	if !strings.Contains(joined, "NEW-CHILD-CERT-CRASH") {
		t.Fatalf("expected fresh NEW-CHILD-CERT-CRASH captured in diagnostics:\n%s", joined)
	}
	if strings.Contains(joined, "OLD-CHILD-STALE-OUTPUT") {
		t.Fatalf("stale OLD-CHILD-STALE-OUTPUT must NEVER leak into post-reload diagnostics:\n%s", joined)
	}
	if len(sweepAges) < 2 || sweepAges[0] != 0 || sweepAges[1] != 2*time.Minute {
		t.Fatalf("expected cold startup sweep(0) then periodic sweep(2m), got %v", sweepAges)
	}
	caCount := strings.Count(joined, "CA 根证书将于")
	if caCount != 2 {
		t.Fatalf("expected CA warning rate-limited to 2 occurrences (initial + after 25h), got %d:\n%s", caCount, joined)
	}
	rotCount := strings.Count(joined, "disk-full-rotate-err")
	if rotCount != 2 {
		t.Fatalf("expected log-rotation failure warning rate-limited to 2 occurrences (initial + after 25h), got %d:\n%s", rotCount, joined)
	}
}

func TestWindowsStartupProbeTimeoutCoversTAPWindowsDHCPSleep(t *testing.T) {
	t.Parallel()

	// OpenVPN tap-windows6 performs a mandatory 10-second DHCP sleep ("Sleeping for 10 seconds...")
	// before binding the business UDP/TCP port; startup probe timeout must leave ample margin above 10s.
	tapTimeout := defaultWindowsStartupProbeTimeoutForMode(WindowsDriverTAP)
	if tapTimeout < 20*time.Second {
		t.Fatalf("TAP mode startup probe timeout %s is too short for tap-windows6 10s DHCP sleep", tapTimeout)
	}
	dcoTimeout := defaultWindowsStartupProbeTimeoutForMode(WindowsDriverDCO)
	if dcoTimeout < 10*time.Second {
		t.Fatalf("DCO mode startup probe timeout %s is unexpectedly short", dcoTimeout)
	}
}

func TestWindowsLiveLogRotationPolicyLockSafetyAndPendingDiagFlush(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	logPath := filepath.Join(root, "server.log")
	bakPath := logPath + ".1"
	if err := os.WriteFile(logPath, bytes.Repeat([]byte("A"), 2048), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bakPath, []byte("existing-backup"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Policy check: daytime >maxBytes waits for maintenance window; 03:00-05:00 rotates; >=5x emergency rotates anytime.
	daytime := time.Date(2026, 6, 1, 14, 0, 0, 0, time.Local)
	maintTime := time.Date(2026, 6, 1, 3, 30, 0, 0, time.Local)
	if rot, _ := shouldRotateWindowsLiveLog(logPath, 1024, daytime); rot {
		t.Fatal("daytime log between 1x and 5x maxBytes must wait for maintenance window")
	}
	if rot, emerg := shouldRotateWindowsLiveLog(logPath, 1024, maintTime); !rot || emerg {
		t.Fatalf("maintenance window log >1x maxBytes should schedule non-emergency rotation, got rot=%v emerg=%v", rot, emerg)
	}
	if rot, emerg := shouldRotateWindowsLiveLog(logPath, 256, daytime); !rot || !emerg {
		t.Fatalf("daytime log >=5x maxBytes must trigger emergency rotation, got rot=%v emerg=%v", rot, emerg)
	}

	// 2. Simulate OpenVPN Windows --log-append lock (GENERIC_WRITE, FILE_SHARE_READ only):
	//    RotateLogFileIfNeeded(..., copyTruncate=false) MUST fail fast with ERROR_SHARING_VIOLATION
	//    without deleting existing server.log.1, and tryAppendServiceDiagnosticLineWithHooks MUST return false.
	lpPtr, err := windows.UTF16PtrFromString(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lockH, err := windows.CreateFile(lpPtr, windows.GENERIC_WRITE, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("open simulated OpenVPN FILE_SHARE_READ lock: %v", err)
	}

	if rotated, rerr := RotateLogFileIfNeeded(logPath, 1024, false, nil); rotated || !isWindowsFileLockError(rerr) {
		_ = windows.CloseHandle(lockH)
		t.Fatalf("expected non-copyTruncate rotate on locked file to fail fast with sharing violation, rotated=%v err=%v", rotated, rerr)
	}
	if bakData, berr := os.ReadFile(bakPath); berr != nil || string(bakData) != "existing-backup" {
		_ = windows.CloseHandle(lockH)
		t.Fatalf("failed non-copyTruncate rotation must NEVER delete existing .1 backup, got %q err=%v", string(bakData), berr)
	}
	if ok := tryAppendServiceDiagnosticLineWithHooks(logPath, "2026-06-01 14:00:00 [EnterpriseVPN-Server] locked-line\n", nil, nil); ok {
		_ = windows.CloseHandle(lockH)
		t.Fatal("expected tryAppendServiceDiagnosticLineWithHooks to return false while OpenVPN holds FILE_SHARE_READ lock")
	}

	// 3. Once OpenVPN releases handle (stops), pending diagnostics flush cleanly into server.log!
	_ = windows.CloseHandle(lockH)
	if ok := tryAppendServiceDiagnosticLineWithHooks(logPath, "2026-06-01 14:00:00 [EnterpriseVPN-Server] buffered-warning\n", nil, nil); !ok {
		t.Fatal("expected tryAppendServiceDiagnosticLineWithHooks to succeed after OpenVPN releases lock")
	}
	raw, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(raw), "buffered-warning") {
		t.Fatalf("expected buffered diagnostic written after unlock, got %q err=%v", string(raw), err)
	}
}

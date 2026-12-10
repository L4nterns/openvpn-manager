//go:build darwin

package infra

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDarwinVerifyLocalTCPPortOwnerKernelExecPathAndExact127001(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	realBin := filepath.Join(dir, "openvpn")
	if err := os.WriteFile(realBin, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	spoofBin := filepath.Join(dir, "evil")
	if err := os.WriteFile(spoofBin, []byte("evil"), 0o755); err != nil {
		t.Fatal(err)
	}

	makeProcArgs2 := func(execPath, argv0 string) []byte {
		var buf []byte
		var argc [4]byte
		binary.LittleEndian.PutUint32(argc[:], 1)
		buf = append(buf, argc[:]...)
		buf = append(buf, []byte(execPath)...)
		buf = append(buf, 0, 0)
		buf = append(buf, []byte(argv0)...)
		buf = append(buf, 0)
		return buf
	}

	// 1. Primary path uses kern.procargs2 real exec_path (immune to spoofed argv[0]) and ignores 127.0.0.2 / ::1.
	netstatOut := strings.Join([]string{
		"tcp4       0      0  127.0.0.2.7505         *.*                    LISTEN      131072 131072 evil:2002          0 0x0002",
		"tcp6       0      0  ::1.7505               *.*                    LISTEN      131072 131072 evil6:2003         0 0x0002",
		"tcp4       0      0  127.0.0.1.7505         *.*                    LISTEN      131072 131072 openvpn:11475      0 0x0002",
	}, "\n")
	insp := &DarwinNetworkInspector{
		runCmd: func(name string, args ...string) ([]byte, error) {
			if name == "/usr/sbin/netstat" {
				return []byte(netstatOut), nil
			}
			t.Fatalf("unexpected command invocation %s %v when sysctl succeeds", name, args)
			return nil, nil
		},
		sysctlProcFn: func(name string, args ...int) (*unix.KinfoProc, error) {
			kp := &unix.KinfoProc{}
			kp.Eproc.Ucred.Uid = uint32(os.Geteuid())
			return kp, nil
		},
		sysctlRawFn: func(name string, args ...int) ([]byte, error) {
			if name != "kern.procargs2" || len(args) != 1 || args[0] != 11475 {
				t.Fatalf("unexpected sysctlRaw(%q, %v)", name, args)
			}
			return makeProcArgs2(realBin, spoofBin), nil
		},
	}
	if err := insp.VerifyLocalTCPPortOwner(7505, realBin); err != nil {
		t.Fatalf("expected VerifyLocalTCPPortOwner success via kern.procargs2, got %v", err)
	}

	// 2. Spoofed argv[0] matching expectedExePath while real exec_path is evil MUST be rejected.
	inspSpoofed := &DarwinNetworkInspector{
		runCmd:       insp.runCmd,
		sysctlProcFn: insp.sysctlProcFn,
		sysctlRawFn: func(name string, args ...int) ([]byte, error) {
			return makeProcArgs2(spoofBin, realBin), nil
		},
	}
	if err := inspSpoofed.VerifyLocalTCPPortOwner(7505, realBin); !errors.Is(err, ErrMgmtOwnerMismatch) {
		t.Fatalf("expected ErrMgmtOwnerMismatch for mismatched real exec_path, got %v", err)
	}

	// 3. Fallback to `lsof -nP -a -p <pid> -d txt -Fn` when kern.procargs2 fails.
	lsofCalled := false
	inspFallback := &DarwinNetworkInspector{
		runCmd: func(name string, args ...string) ([]byte, error) {
			if name == "/usr/sbin/netstat" {
				return []byte(netstatOut), nil
			}
			if name == "/usr/sbin/lsof" {
				lsofCalled = true
				return []byte("p11475\nn" + realBin + "\nn/usr/lib/dyld\n"), nil
			}
			t.Fatalf("unexpected command %s %v", name, args)
			return nil, nil
		},
		sysctlProcFn: insp.sysctlProcFn,
		sysctlRawFn: func(string, ...int) ([]byte, error) {
			return nil, unix.EINVAL
		},
	}
	if err := inspFallback.VerifyLocalTCPPortOwner(7505, realBin); err != nil {
		t.Fatalf("expected lsof txt fallback success, got %v", err)
	}
	if !lsofCalled {
		t.Fatal("expected lsof -d txt -Fn fallback to be invoked")
	}

	// 4. Only 127.0.0.2 / ::1 listeners -> must fail as not listening on 127.0.0.1.
	poisonOnly := "tcp4       0      0  127.0.0.2.7505         *.*                    LISTEN      131072 131072 evil:2002          0 0x0002\n" +
		"tcp6       0      0  ::1.7505               *.*                    LISTEN      131072 131072 evil6:2003         0 0x0002\n"
	inspPoisonOnly := &DarwinNetworkInspector{
		runCmd: func(name string, args ...string) ([]byte, error) {
			if name == "/usr/sbin/netstat" {
				return []byte(poisonOnly), nil
			}
			return nil, nil
		},
	}
	if err := inspPoisonOnly.VerifyLocalTCPPortOwner(7505, realBin); err == nil {
		t.Fatal("expected 127.0.0.2 / ::1 only listeners NOT to satisfy 127.0.0.1 verification")
	}
}

package infra

import (
	"bytes"
	"net/netip"
	"strconv"
	"strings"

	"ovpn-manager/internal/domain"
)

var ipv4Loopback127001 = netip.AddrFrom4([4]byte{127, 0, 0, 1})

// parseDarwinNetstatAddrPort parses macOS `netstat -anv` local address tokens such as:
// "127.0.0.1.7505", "*.1194", "::1.7505", "fe80::1%lo0.7505", "*.*".
func parseDarwinNetstatAddrPort(token string) (addr netip.Addr, isWildcard bool, port int, ok bool) {
	token = strings.TrimSpace(token)
	dot := strings.LastIndexByte(token, '.')
	if dot <= 0 || dot >= len(token)-1 {
		return netip.Addr{}, false, 0, false
	}
	hostPart := token[:dot]
	portPart := token[dot+1:]
	p, err := strconv.Atoi(portPart)
	if err != nil || p < 1 || p > 65535 {
		return netip.Addr{}, false, 0, false
	}
	if hostPart == "*" {
		return netip.Addr{}, true, p, true
	}
	if zoneIdx := strings.IndexByte(hostPart, '%'); zoneIdx > 0 {
		hostPart = hostPart[:zoneIdx]
	}
	parsed, err := netip.ParseAddr(hostPart)
	if err != nil {
		return netip.Addr{}, false, 0, false
	}
	return parsed.Unmap(), false, p, true
}

// parseDarwinNetstatProtoFamily classifies macOS netstat protocol tokens (tcp4, tcp6, tcp46, udp4, udp6, udp46).
func parseDarwinNetstatProtoFamily(tok string, want domain.Proto) (matchProto bool, supportsV4 bool, supportsV6 bool) {
	lower := strings.ToLower(strings.TrimSpace(tok))
	switch want {
	case domain.ProtoTCP:
		if !strings.HasPrefix(lower, "tcp") {
			return false, false, false
		}
		suffix := lower[3:]
		return true, suffix == "" || strings.Contains(suffix, "4"), suffix == "" || strings.Contains(suffix, "6")
	case domain.ProtoUDP:
		if !strings.HasPrefix(lower, "udp") {
			return false, false, false
		}
		suffix := lower[3:]
		return true, suffix == "" || strings.Contains(suffix, "4"), suffix == "" || strings.Contains(suffix, "6")
	default:
		return false, false, false
	}
}

type darwinNetstatEntry struct {
	Addr       netip.Addr
	IsWildcard bool
	SupportsV4 bool
	SupportsV6 bool
	Port       int
	PID        int
}

func parseDarwinNetstatPID(fields []string, startIdx int) int {
	for i := startIdx; i < len(fields); i++ {
		tok := fields[i]
		// macOS netstat -anv prints process identity as "<procname>:<pid>" (e.g. "openvpn:11475").
		if strings.Count(tok, ":") != 1 || strings.ContainsAny(tok, "/[]") {
			continue
		}
		colon := strings.LastIndexByte(tok, ':')
		if colon <= 0 || colon >= len(tok)-1 {
			continue
		}
		pid, err := strconv.Atoi(tok[colon+1:])
		if err == nil && pid > 0 {
			return pid
		}
	}
	return 0
}

// parseDarwinNetstatOutput parses macOS `netstat -anv -p tcp` or `-p udp` output for listening sockets.
func parseDarwinNetstatOutput(output string, proto domain.Proto) []darwinNetstatEntry {
	var out []darwinNetstatEntry
	for _, raw := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 5 {
			continue
		}
		okProto, v4, v6 := parseDarwinNetstatProtoFamily(fields[0], proto)
		if !okProto {
			continue
		}
		pidStart := 5
		if proto == domain.ProtoTCP {
			if len(fields) < 6 || !strings.EqualFold(fields[5], "LISTEN") {
				continue
			}
			pidStart = 6
		}
		addr, isWildcard, port, ok := parseDarwinNetstatAddrPort(fields[3])
		if !ok {
			continue
		}
		out = append(out, darwinNetstatEntry{
			Addr:       addr,
			IsWildcard: isWildcard,
			SupportsV4: v4,
			SupportsV6: v6,
			Port:       port,
			PID:        parseDarwinNetstatPID(fields, pidStart),
		})
	}
	return out
}

func darwinNetstatMatchesBind(entries []darwinNetstatEntry, port int, bindIP string) bool {
	var wantAddr netip.Addr
	hasBind := false
	if trimmed := strings.TrimSpace(bindIP); trimmed != "" {
		if parsed, err := netip.ParseAddr(trimmed); err == nil {
			wantAddr = parsed.Unmap()
			hasBind = true
		}
	}
	for _, e := range entries {
		if e.Port != port {
			continue
		}
		if !hasBind {
			return true
		}
		if e.IsWildcard {
			if (wantAddr.Is4() && e.SupportsV4) || (wantAddr.Is6() && e.SupportsV6) {
				return true
			}
			continue
		}
		if e.Addr == wantAddr ||
			(wantAddr.Is4() && e.SupportsV4 && e.Addr.IsUnspecified()) ||
			(wantAddr.Is6() && e.Addr.Is6() && e.Addr.IsUnspecified()) {
			return true
		}
	}
	return false
}

// selectDarwinLocalIPv4TCPPIDs selects listening PIDs capable of serving IPv4 127.0.0.1:<port>:
// exact 127.0.0.1 (including ::ffff:127.0.0.1) or IPv4-capable wildcards (* / 0.0.0.0 / dual-stack ::).
// Explicitly excludes 127.0.0.2+, ::1, and IPv6-only sockets so unprivileged peers cannot poison verification.
func selectDarwinLocalIPv4TCPPIDs(entries []darwinNetstatEntry, port int) (exactPIDs []int, anyPIDs []int, exactListening bool, anyListening bool) {
	seenExact := make(map[int]struct{})
	seenAny := make(map[int]struct{})
	for _, e := range entries {
		if e.Port != port {
			continue
		}
		if !e.IsWildcard {
			norm := e.Addr.Unmap()
			if norm == ipv4Loopback127001 {
				exactListening = true
				if e.PID > 0 {
					if _, dup := seenExact[e.PID]; !dup {
						seenExact[e.PID] = struct{}{}
						exactPIDs = append(exactPIDs, e.PID)
					}
				}
				continue
			}
			if norm.IsUnspecified() && e.SupportsV4 {
				anyListening = true
				if e.PID > 0 {
					if _, dup := seenAny[e.PID]; !dup {
						seenAny[e.PID] = struct{}{}
						anyPIDs = append(anyPIDs, e.PID)
					}
				}
			}
			continue
		}
		if e.SupportsV4 {
			anyListening = true
			if e.PID > 0 {
				if _, dup := seenAny[e.PID]; !dup {
					seenAny[e.PID] = struct{}{}
					anyPIDs = append(anyPIDs, e.PID)
				}
			}
		}
	}
	return exactPIDs, anyPIDs, exactListening, anyListening
}

// parseDarwinLsofPIDs extracts unique positive PIDs from `lsof -nP -a -F p ...` output.
func parseDarwinLsofPIDs(output string) []int {
	seen := make(map[int]struct{})
	var pids []int
	for _, raw := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if len(line) < 2 || line[0] != 'p' {
			continue
		}
		pid, err := strconv.Atoi(line[1:])
		if err != nil || pid <= 0 {
			continue
		}
		if _, dup := seen[pid]; !dup {
			seen[pid] = struct{}{}
			pids = append(pids, pid)
		}
	}
	return pids
}

// parseDarwinLsofLocalTCPPIDs extracts unique PIDs from `lsof -nP -a -F pTn ...` output,
// accepting ONLY exact 127.0.0.1 (including [::ffff:127.0.0.1]) or wildcard (* / 0.0.0.0 / [::]) listeners on port.
// Explicitly excludes 127.0.0.2+ and [::1] so they cannot poison 127.0.0.1 verification.
func parseDarwinLsofLocalTCPPIDs(output string, port int) []int {
	if port < 1 || port > 65535 {
		return nil
	}
	portSuffix := ":" + strconv.Itoa(port)
	var loopbackPIDs, wildcardPIDs []int
	seenLoopback := make(map[int]struct{})
	seenWildcard := make(map[int]struct{})

	curPID := 0
	for _, raw := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if len(line) < 2 {
			continue
		}
		switch line[0] {
		case 'p':
			if pid, err := strconv.Atoi(line[1:]); err == nil && pid > 0 {
				curPID = pid
			} else {
				curPID = 0
			}
		case 'n':
			if curPID <= 0 {
				continue
			}
			addrPort := strings.TrimSpace(line[1:])
			if !strings.HasSuffix(addrPort, portSuffix) {
				continue
			}
			host := strings.TrimSuffix(addrPort, portSuffix)
			host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
			if host == "*" {
				if _, dup := seenWildcard[curPID]; !dup {
					seenWildcard[curPID] = struct{}{}
					wildcardPIDs = append(wildcardPIDs, curPID)
				}
				continue
			}
			parsed, err := netip.ParseAddr(host)
			if err != nil {
				continue
			}
			norm := parsed.Unmap()
			if norm == ipv4Loopback127001 {
				if _, dup := seenLoopback[curPID]; !dup {
					seenLoopback[curPID] = struct{}{}
					loopbackPIDs = append(loopbackPIDs, curPID)
				}
			} else if norm.IsUnspecified() {
				if _, dup := seenWildcard[curPID]; !dup {
					seenWildcard[curPID] = struct{}{}
					wildcardPIDs = append(wildcardPIDs, curPID)
				}
			}
		}
	}
	if len(loopbackPIDs) > 0 {
		return loopbackPIDs
	}
	return wildcardPIDs
}

// parseDarwinProcArgs2ExecPath extracts the kernel-recorded NUL-terminated exec_path
// immediately after the 4-byte argc int32 in a macOS KERN_PROCARGS2 sysctl buffer.
func parseDarwinProcArgs2ExecPath(raw []byte) (string, bool) {
	if len(raw) <= 4 {
		return "", false
	}
	rest := raw[4:]
	nul := bytes.IndexByte(rest, 0)
	if nul <= 0 {
		return "", false
	}
	exe := strings.TrimSpace(string(rest[:nul]))
	if exe == "" || strings.ContainsAny(exe, "\r\n") {
		return "", false
	}
	return exe, true
}

// parseDarwinLsofTxtExecPath extracts the kernel text-segment executable path from
// `lsof -nP -a -p <pid> -d txt -Fn` output (first absolute `n/...` entry).
func parseDarwinLsofTxtExecPath(output string) (string, bool) {
	for _, raw := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		if len(raw) < 2 || raw[0] != 'n' {
			continue
		}
		p := strings.TrimSpace(raw[1:])
		if strings.HasPrefix(p, "/") {
			return p, true
		}
	}
	return "", false
}

// parseDarwinPSIdentity parses `/bin/ps -p <pid> -o uid=,comm=` preserving spaces inside executable paths.
func parseDarwinPSIdentity(output string) (uid uint32, exePath string, ok bool) {
	for _, raw := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		sep := strings.IndexAny(line, " \t")
		if sep <= 0 {
			continue
		}
		uidVal, err := strconv.ParseUint(strings.TrimSpace(line[:sep]), 10, 32)
		if err != nil {
			continue
		}
		exe := strings.TrimSpace(line[sep+1:])
		if exe == "" {
			continue
		}
		return uint32(uidVal), exe, true
	}
	return 0, "", false
}

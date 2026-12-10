//go:build windows

package infra

import (
	"bytes"
	"encoding/binary"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modKernel32Decode       = windows.NewLazySystemDLL("kernel32.dll")
	procMultiByteToWideChar = modKernel32Decode.NewProc("MultiByteToWideChar")
)

const winCPACP = 0

func decodeUTF16Pairs(data []byte, bigEndian bool) []byte {
	n := len(data) / 2
	u16 := make([]uint16, n)
	if bigEndian {
		for i := 0; i < n; i++ {
			u16[i] = binary.BigEndian.Uint16(data[i*2:])
		}
	} else {
		for i := 0; i < n; i++ {
			u16[i] = binary.LittleEndian.Uint16(data[i*2:])
		}
	}
	return []byte(string(utf16.Decode(u16)))
}

// DecodeWindowsCommandOutput converts raw stdout/stderr bytes from Windows CLI tools
// (such as schtasks, netsh, pnputil, icacls, sc under -H=windowsgui / CREATE_NO_WINDOW)
// into valid UTF-8:
//  1. Decodes UTF-16LE / UTF-16BE (with BOM or un-BOM'd ASCII-heavy NUL-interleaved pairs).
//  2. Preserves already-valid UTF-8 (stripping an optional UTF-8 BOM).
//  3. Decodes legacy ANSI/OEM system code page bytes (e.g. CP936 GBK) via Win32
//     MultiByteToWideChar(CP_ACP, 0, ...) so localized XML and error messages are valid UTF-8.
func DecodeWindowsCommandOutput(raw []byte) []byte {
	if len(raw) == 0 {
		return raw
	}
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		return decodeUTF16Pairs(raw[2:], false)
	}
	if len(raw) >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
		return decodeUTF16Pairs(raw[2:], true)
	}
	if len(raw) >= 2 && len(raw)%2 == 0 {
		sampleLen := len(raw)
		if sampleLen > 64 {
			sampleLen = 64
		}
		sampleLen -= sampleLen % 2
		oddNuls, evenNuls := 0, 0
		for i := 0; i < sampleLen; i += 2 {
			if raw[i] == 0 {
				evenNuls++
			}
			if raw[i+1] == 0 {
				oddNuls++
			}
		}
		pairs := sampleLen / 2
		if pairs > 0 && oddNuls > 0 && evenNuls == 0 && oddNuls*2 >= pairs {
			return decodeUTF16Pairs(raw, false)
		}
		if pairs > 0 && evenNuls > 0 && oddNuls == 0 && evenNuls*2 >= pairs {
			return decodeUTF16Pairs(raw, true)
		}
	}

	trimmed := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	if utf8.Valid(trimmed) {
		return trimmed
	}
	if decoded, ok := decodeCodePageToUTF8(trimmed, winCPACP); ok {
		return decoded
	}
	return []byte(strings.ToValidUTF8(string(trimmed), "\uFFFD"))
}

func decodeCodePageToUTF8(raw []byte, codePage uint32) ([]byte, bool) {
	if len(raw) == 0 {
		return raw, true
	}
	if procMultiByteToWideChar.Find() != nil {
		return nil, false
	}
	n, _, _ := procMultiByteToWideChar.Call(
		uintptr(codePage),
		0,
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(int32(len(raw))),
		0,
		0,
	)
	if n == 0 {
		return nil, false
	}
	wbuf := make([]uint16, int(n))
	written, _, _ := procMultiByteToWideChar.Call(
		uintptr(codePage),
		0,
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(int32(len(raw))),
		uintptr(unsafe.Pointer(&wbuf[0])),
		uintptr(int32(len(wbuf))),
	)
	if written == 0 {
		return nil, false
	}
	return []byte(string(utf16.Decode(wbuf[:int(written)]))), true
}

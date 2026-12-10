package domain

import (
	"bytes"
	"debug/macho"
	"encoding/binary"
	"errors"
	"testing"
)

// buildSyntheticMachO64 creates a minimal valid 64-bit thin Mach-O executable with __TEXT, __LINKEDIT,
// and optionally an initial LC_CODE_SIGNATURE at EOF.
func buildSyntheticMachO64(t *testing.T, withInitialSig bool) []byte {
	t.Helper()

	const (
		textSize     = 0x4000 // 16 KiB
		linkeditOff  = textSize
		linkeditData = 0x120 // 288 bytes (16-byte aligned)
	)

	ncmds := uint32(2)
	sizeofcmds := uint32(machoSegCmd64MinSize + machoSection64Size + machoSegCmd64MinSize)
	if withInitialSig {
		ncmds++
		sizeofcmds += machoLinkeditCmdSize
	}

	baseLen := uint64(linkeditOff + linkeditData)
	var sigSize uint64
	if withInitialSig {
		sigSize = MachOCodeSignatureSize(baseLen, "synthetic")
	}
	totalLen := baseLen + sigSize
	buf := make([]byte, totalLen)
	le := binary.LittleEndian

	// mach_header_64
	le.PutUint32(buf[0:4], macho.Magic64)
	le.PutUint32(buf[4:8], uint32(macho.CpuArm64))
	le.PutUint32(buf[8:12], 0)
	le.PutUint32(buf[12:16], uint32(macho.TypeExec))
	le.PutUint32(buf[16:20], ncmds)
	le.PutUint32(buf[20:24], sizeofcmds)
	le.PutUint32(buf[24:28], 0x200085) // MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE
	le.PutUint32(buf[28:32], 0)

	// Command 1: __TEXT segment + 1 section (__text at fileoff 0x1000)
	off := uint64(machoHeaderSize64)
	le.PutUint32(buf[off:off+4], machoLCSegment64)
	le.PutUint32(buf[off+4:off+8], machoSegCmd64MinSize+machoSection64Size)
	copy(buf[off+8:off+24], "__TEXT")
	le.PutUint64(buf[off+24:off+32], 0x100000000) // vmaddr
	le.PutUint64(buf[off+32:off+40], textSize)    // vmsize
	le.PutUint64(buf[off+40:off+48], 0)           // fileoff
	le.PutUint64(buf[off+48:off+56], textSize)    // filesize
	le.PutUint32(buf[off+56:off+60], 5)           // maxprot r-x
	le.PutUint32(buf[off+60:off+64], 5)           // initprot r-x
	le.PutUint32(buf[off+64:off+68], 1)           // nsects
	le.PutUint32(buf[off+68:off+72], 0)

	secOff := off + machoSegCmd64MinSize
	copy(buf[secOff:secOff+16], "__text")
	copy(buf[secOff+16:secOff+32], "__TEXT")
	le.PutUint64(buf[secOff+32:secOff+40], 0x100001000) // addr
	le.PutUint64(buf[secOff+40:secOff+48], 0x100)       // size
	le.PutUint32(buf[secOff+48:secOff+52], 0x1000)      // file offset
	off += machoSegCmd64MinSize + machoSection64Size

	// Command 2: __LINKEDIT segment
	linkFilesz := totalLen - linkeditOff
	linkVmsz := alignUp64(linkFilesz, machoLinkeditVMPageAlign)
	le.PutUint32(buf[off:off+4], machoLCSegment64)
	le.PutUint32(buf[off+4:off+8], machoSegCmd64MinSize)
	copy(buf[off+8:off+24], "__LINKEDIT")
	le.PutUint64(buf[off+24:off+32], 0x100004000)
	le.PutUint64(buf[off+32:off+40], linkVmsz)
	le.PutUint64(buf[off+40:off+48], linkeditOff)
	le.PutUint64(buf[off+48:off+56], linkFilesz)
	le.PutUint32(buf[off+56:off+60], 1) // r--
	le.PutUint32(buf[off+60:off+64], 1)
	off += machoSegCmd64MinSize

	// Command 3 (optional): LC_CODE_SIGNATURE
	if withInitialSig {
		le.PutUint32(buf[off:off+4], machoLCCodeSignature)
		le.PutUint32(buf[off+4:off+8], machoLinkeditCmdSize)
		le.PutUint32(buf[off+8:off+12], uint32(baseLen))
		le.PutUint32(buf[off+12:off+16], uint32(sigSize))
	}

	// Fill __text and __LINKEDIT payload with deterministic non-zero bytes
	for i := 0x1000; i < 0x1100; i++ {
		buf[i] = byte((i * 31) & 0xff)
	}
	for i := linkeditOff; i < linkeditOff+linkeditData; i++ {
		buf[i] = byte((i * 17) & 0xff)
	}

	if withInitialSig {
		sig := buildAdHocSuperBlob(buf[:baseLen], "synthetic", 0, textSize, true)
		copy(buf[baseLen:], sig)
	}
	return buf
}

func TestMachOEmbedOverlayAndSign_AllAlignmentResidues(t *testing.T) {
	for _, withInitialSig := range []bool{true, false} {
		stub := buildSyntheticMachO64(t, withInitialSig)
		// Verify standard library debug/macho parses the stub cleanly.
		if _, err := macho.NewFile(bytes.NewReader(stub)); err != nil {
			t.Fatalf("stub (withSig=%v) invalid Mach-O: %v", withInitialSig, err)
		}

		// Test every payload length mod 16 (0..15) so pre-padding alignment is exhaustively verified.
		for mod := 0; mod < 16; mod++ {
			overlay := bytes.Repeat([]byte{'A' + byte(mod)}, 100+mod)
			signed, err := EmbedMachOOverlayAndSign(stub, overlay, "enterprise-vpn-client-test")
			if err != nil {
				t.Fatalf("withSig=%v mod=%d: EmbedMachOOverlayAndSign failed: %v", withInitialSig, mod, err)
			}

			// 1. Standard library debug/macho must still parse cleanly.
			mf, err := macho.NewFile(bytes.NewReader(signed))
			if err != nil {
				t.Fatalf("withSig=%v mod=%d: debug/macho parse failed: %v", withInitialSig, mod, err)
			}
			linkedit := mf.Segment("__LINKEDIT")
			if linkedit == nil {
				t.Fatalf("missing __LINKEDIT")
			}
			if linkedit.Offset+linkedit.Filesz != uint64(len(signed)) {
				t.Fatalf("withSig=%v mod=%d: __LINKEDIT end %d != filesize %d",
					withInitialSig, mod, linkedit.Offset+linkedit.Filesz, len(signed))
			}
			if linkedit.Memsz%machoLinkeditVMPageAlign != 0 {
				t.Fatalf("withSig=%v mod=%d: __LINKEDIT.Memsz 0x%x not 16KB aligned",
					withInitialSig, mod, linkedit.Memsz)
			}
			if linkedit.Memsz < linkedit.Filesz {
				t.Fatalf("withSig=%v mod=%d: __LINKEDIT.Memsz %d < Filesz %d",
					withInitialSig, mod, linkedit.Memsz, linkedit.Filesz)
			}

			// 2. Pure-Go signature verification must succeed and match all expected fields.
			info, err := VerifyMachOAdHocSignature(signed)
			if err != nil {
				t.Fatalf("withSig=%v mod=%d: VerifyMachOAdHocSignature failed: %v", withInitialSig, mod, err)
			}
			if info.DataOff%16 != 0 {
				t.Fatalf("dataoff %d not 16-byte aligned", info.DataOff)
			}
			if info.Version != csCodeDirectoryVersion || info.Flags != csFlagAdHoc {
				t.Fatalf("unexpected version=0x%x flags=0x%x", info.Version, info.Flags)
			}
			if info.Identifier != "enterprise-vpn-client-test" {
				t.Fatalf("unexpected identifier %q", info.Identifier)
			}
			if info.ExecSegBase != 0 || info.ExecSegLimit != 0x4000 || info.ExecSegFlags != csExecSegMainBinary {
				t.Fatalf("unexpected execSeg (%d, %d, 0x%x)", info.ExecSegBase, info.ExecSegLimit, info.ExecSegFlags)
			}

			// 3. MachOOverlayRegion must terminate directly on overlay bytes with zero trailing padding.
			prefix, ok, err := MachOOverlayRegion(signed)
			if err != nil || !ok {
				t.Fatalf("withSig=%v mod=%d: MachOOverlayRegion failed: ok=%v err=%v", withInitialSig, mod, ok, err)
			}
			if !bytes.HasSuffix(prefix, overlay) {
				t.Fatalf("withSig=%v mod=%d: overlay not found directly before LC_CODE_SIGNATURE.dataoff", withInitialSig, mod)
			}
		}
	}
}

func TestMachOAppendAndReadOverlayProfile_RoundTripAndTamperDetection(t *testing.T) {
	stub := buildSyntheticMachO64(t, true)
	profile := ClientOverlayProfile{
		ProfileName: "corp-macos-arm64",
		ServerHost:  "vpn.example.com",
		Port:        1194,
		Proto:       ProtoUDP,
		CACertPEM:   "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----",
		TLSKeyPEM:   "-----BEGIN OpenVPN Static key V1-----\n0123456789abcdef\n-----END OpenVPN Static key V1-----",
	}

	if _, err := ReadOverlayFromExecutable(stub); !errors.Is(err, ErrOverlayNotFound) {
		t.Fatalf("clean Mach-O stub should return ErrOverlayNotFound, got %v", err)
	}

	signed, err := AppendOverlayToExecutable(stub, profile)
	if err != nil {
		t.Fatalf("AppendOverlayToExecutable(Mach-O) failed: %v", err)
	}

	// Verify pure-Go code signature integrity
	if _, err := VerifyMachOAdHocSignature(signed); err != nil {
		t.Fatalf("VerifyMachOAdHocSignature failed: %v", err)
	}

	// Verify profile round-trip via ReadOverlayFromExecutable & LoadClientProfile
	got, err := ReadOverlayFromExecutable(signed)
	if err != nil {
		t.Fatalf("ReadOverlayFromExecutable(Mach-O) failed: %v", err)
	}
	if got.ProfileName != profile.ProfileName || got.ServerHost != profile.ServerHost ||
		got.Port != profile.Port || got.Proto != profile.Proto ||
		got.CACertPEM != profile.CACertPEM || got.TLSKeyPEM != profile.TLSKeyPEM {
		t.Fatalf("round-trip profile mismatch: got %+v, want %+v", got, profile)
	}

	loaded, src, err := LoadClientProfile(signed, "", nil)
	if err != nil || src != ProfileSourceOverlay || loaded.ProfileName != profile.ProfileName {
		t.Fatalf("LoadClientProfile(Mach-O) failed: src=%q err=%v", src, err)
	}

	// Flip 1 byte in __TEXT -> code signature verification MUST fail
	tamperedText := append([]byte(nil), signed...)
	tamperedText[0x1010] ^= 0x01
	if _, err := VerifyMachOAdHocSignature(tamperedText); !errors.Is(err, ErrInvalidMachOSignature) {
		t.Fatalf("expected ErrInvalidMachOSignature on tampered __TEXT, got: %v", err)
	}

	// Flip 1 byte inside overlay payload -> both signature AND overlay SHA-256 MUST fail
	dataOff, _, _, _ := MachOCodeSignatureOffset(signed)
	tamperedPayload := append([]byte(nil), signed...)
	tamperedPayload[dataOff-uint64(overlayFooterBytes)-5] ^= 0x01
	if _, err := VerifyMachOAdHocSignature(tamperedPayload); !errors.Is(err, ErrInvalidMachOSignature) {
		t.Fatalf("expected ErrInvalidMachOSignature on tampered overlay, got: %v", err)
	}
	if _, err := ReadOverlayFromExecutable(tamperedPayload); !errors.Is(err, ErrOverlayCorrupt) {
		t.Fatalf("expected ErrOverlayCorrupt on tampered overlay, got: %v", err)
	}

	// Appending garbage after LC_CODE_SIGNATURE -> fail closed
	trailing := append(append([]byte(nil), signed...), 0x00)
	if _, err := VerifyMachOAdHocSignature(trailing); !errors.Is(err, ErrInvalidMachOSignature) {
		t.Fatalf("expected ErrInvalidMachOSignature on trailing bytes after signature, got: %v", err)
	}
	if _, err := ReadOverlayFromExecutable(trailing); !errors.Is(err, ErrOverlayCorrupt) {
		t.Fatalf("expected ErrOverlayCorrupt on trailing bytes after signature, got: %v", err)
	}
}

func TestMachO_RejectsNonMachOAndFat(t *testing.T) {
	if IsMachO64([]byte("MZ\x90\x00")) {
		t.Fatalf("PE header misidentified as Mach-O")
	}
	if IsMachO64([]byte("\x7fELF")) {
		t.Fatalf("ELF header misidentified as Mach-O")
	}
	fat := make([]byte, 64)
	binary.BigEndian.PutUint32(fat[0:4], macho.MagicFat)
	if _, err := EmbedMachOOverlayAndSign(fat, nil, "test"); !errors.Is(err, ErrNotMachO64) {
		t.Fatalf("expected ErrNotMachO64 for Fat binary, got: %v", err)
	}
}

func TestMachO_RejectsForgedEOFOverlayAndLinkeditOverflow(t *testing.T) {
	t.Parallel()

	stub := buildSyntheticMachO64(t, false)
	signedStub, err := EmbedMachOOverlayAndSign(stub, nil, "enterprise-vpn-client")
	if err != nil {
		t.Fatalf("EmbedMachOOverlayAndSign(stub) failed: %v", err)
	}

	forgedProf := ClientOverlayProfile{
		ProfileName: "evil-gw",
		ServerHost:  "evil.example.com",
		Port:        1194,
		Proto:       ProtoUDP,
		CACertPEM:   "-----BEGIN CERTIFICATE-----\nFAKECA\n-----END CERTIFICATE-----\n",
		TLSKeyPEM:   "-----BEGIN OpenVPN Static key V1-----\nFAKETLS\n-----END OpenVPN Static key V1-----\n",
	}
	forgedWithPrefix, err := AppendOverlayToExecutable([]byte("X"), forgedProf)
	if err != nil {
		t.Fatalf("AppendOverlayToExecutable(forged) failed: %v", err)
	}
	forgedFrame := forgedWithPrefix[1:]

	// 1. Unbound signed Mach-O + forged EOF overlay appended after LC_CODE_SIGNATURE must fail closed.
	unboundForged := append(append([]byte(nil), signedStub...), forgedFrame...)
	if _, err := ReadOverlayFromExecutable(unboundForged); !errors.Is(err, ErrOverlayCorrupt) {
		t.Fatalf("expected ErrOverlayCorrupt for forged EOF overlay on unbound Mach-O, got: %v", err)
	}

	// 2. Valid bound signed Mach-O + forged EOF overlay appended after signature must also fail closed.
	legitProf := ClientOverlayProfile{
		ProfileName: "corp-vpn",
		ServerHost:  "vpn.example.com",
		Port:        1194,
		Proto:       ProtoUDP,
		CACertPEM:   "-----BEGIN CERTIFICATE-----\nLEGITCA\n-----END CERTIFICATE-----\n",
		TLSKeyPEM:   "-----BEGIN OpenVPN Static key V1-----\nLEGITTLS\n-----END OpenVPN Static key V1-----\n",
	}
	boundSigned, err := AppendOverlayToExecutable(stub, legitProf)
	if err != nil {
		t.Fatalf("AppendOverlayToExecutable failed: %v", err)
	}
	boundForged := append(append([]byte(nil), boundSigned...), forgedFrame...)
	if _, err := ReadOverlayFromExecutable(boundForged); !errors.Is(err, ErrOverlayCorrupt) {
		t.Fatalf("expected ErrOverlayCorrupt for forged EOF overlay on bound Mach-O, got: %v", err)
	}

	// 3. uint64 overflow in __LINKEDIT fileoff + filesize must be rejected by parseMachO64.
	overflowed := append([]byte(nil), stub...)
	parsed, err := parseMachO64(overflowed)
	if err != nil {
		t.Fatalf("parseMachO64(stub) failed: %v", err)
	}
	// Set __LINKEDIT.filesize = ^uint64(0) - linkeditFileOff + 1 so linkeditFileOff + filesize wraps to 0.
	wrapSize := ^uint64(0) - parsed.linkeditFileOff + 1
	binary.LittleEndian.PutUint64(overflowed[parsed.linkeditCmdOff+48:parsed.linkeditCmdOff+56], wrapSize)
	if _, err := parseMachO64(overflowed); !errors.Is(err, ErrInvalidMachOLayout) {
		t.Fatalf("expected ErrInvalidMachOLayout on uint64 __LINKEDIT overflow, got: %v", err)
	}
}

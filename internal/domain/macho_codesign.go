package domain

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"debug/macho"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"ovpn-manager/internal/version"
)

const (
	// DefaultMachOIdentifier is the CodeDirectory identifier written when no custom identifier is supplied.
	DefaultMachOIdentifier = version.ClientBinaryName

	machoHeaderSize64    = 32
	machoSegCmd64MinSize = 72
	machoSection64Size   = 80
	machoLinkeditCmdSize = 16

	machoLCSegment64         uint32 = 0x19
	machoLCSymtab            uint32 = 0x02
	machoLCDysymtab          uint32 = 0x0b
	machoLCCodeSignature     uint32 = 0x1d
	machoLCDyldInfo          uint32 = 0x22
	machoLCFunctionStarts    uint32 = 0x26
	machoLCDataInCode        uint32 = 0x29
	machoLCDyldInfoOnly      uint32 = 0x80000022
	machoLCDyldExportsTrie   uint32 = 0x80000033
	machoLCDyldChainedFixups uint32 = 0x80000034

	// Apple Mach-O / XNU code signing constants (osfmk/kern/cs_blobs.h).
	csMagicEmbeddedSignature uint32 = 0xfade0cc0
	csMagicCodeDirectory     uint32 = 0xfade0c02
	csSlotCodeDirectory      uint32 = 0

	csCodeDirectoryVersion uint32 = 0x00020400 // CS_SUPPORTSEXECSEG
	csFlagAdHoc            uint32 = 0x00000002 // CS_ADHOC

	csHashTypeSHA256 uint8 = 2
	csPageSizeBits   uint8 = 12
	csPageSize             = 1 << csPageSizeBits // 4096 bytes

	csExecSegMainBinary uint64 = 0x1

	csSuperBlobSize     = 12 // magic, length, count
	csBlobIndexSize     = 8  // type, offset
	csCodeDirectorySize = 88 // v0x20400 fixed header size

	machoCodeSigAlign        uint64 = 16
	machoLinkeditVMPageAlign uint64 = 0x4000 // 16 KiB (Apple Silicon arm64 page size; also multiple of 4 KiB x86_64)
)

var (
	// ErrNotMachO64 indicates the input is not a thin 64-bit Mach-O binary.
	ErrNotMachO64 = errors.New("输入文件不是 64-bit 单架构 Mach-O 可执行文件")
	// ErrInvalidMachOLayout indicates malformed or unsupported Mach-O load commands / segments.
	ErrInvalidMachOLayout = errors.New("Mach-O 结构或 __LINKEDIT 布局无效")
	// ErrInvalidMachOSignature indicates a missing or corrupted LC_CODE_SIGNATURE blob.
	ErrInvalidMachOSignature = errors.New("Mach-O 代码签名结构或页哈希校验失败")
)

// MachOCodeSignatureInfo summarizes parsed CodeDirectory metadata from a signed 64-bit Mach-O binary.
type MachOCodeSignatureInfo struct {
	DataOff      uint64
	DataSize     uint64
	Version      uint32
	Flags        uint32
	Identifier   string
	CodeLimit    uint64
	PageSize     uint32
	NumCodeSlots uint32
	ExecSegBase  uint64
	ExecSegLimit uint64
	ExecSegFlags uint64
	CDHashSHA256 [sha256.Size]byte
}

type parsedMachO64 struct {
	bo              binary.ByteOrder
	fileType        macho.Type
	ncmds           uint32
	sizeofcmds      uint32
	textFound       bool
	textFileOff     uint64
	textFileSize    uint64
	linkeditFound   bool
	linkeditCmdOff  uint64
	linkeditVMAddr  uint64
	linkeditVMSize  uint64
	linkeditFileOff uint64
	linkeditFileSz  uint64
	hasCodeSig      bool
	codeSigCmdOff   uint64
	codeSigDataOff  uint64
	codeSigDataSize uint64
	maxLinkeditData uint64
	minSectionOff   uint64
}

func alignUp64(v, align uint64) uint64 {
	if align == 0 {
		return v
	}
	rem := v % align
	if rem == 0 {
		return v
	}
	return v + (align - rem)
}

func machoByteOrder(data []byte) (binary.ByteOrder, bool) {
	if len(data) < machoHeaderSize64 {
		return nil, false
	}
	if binary.LittleEndian.Uint32(data[0:4]) == macho.Magic64 {
		return binary.LittleEndian, true
	}
	if binary.BigEndian.Uint32(data[0:4]) == macho.Magic64 {
		return binary.BigEndian, true
	}
	return nil, false
}

// IsMachO64 reports whether data begins with a 64-bit Mach-O header (0xFEEDFACF).
func IsMachO64(data []byte) bool {
	_, ok := machoByteOrder(data)
	return ok
}

func parseMachO64(data []byte) (*parsedMachO64, error) {
	bo, ok := machoByteOrder(data)
	if !ok {
		if len(data) >= 4 {
			be := binary.BigEndian.Uint32(data[0:4])
			if be == macho.MagicFat || be == 0xcafebabf {
				return nil, fmt.Errorf("%w: 不支持 Universal/Fat Mach-O 容器", ErrNotMachO64)
			}
		}
		return nil, ErrNotMachO64
	}

	fileLen := uint64(len(data))
	fileType := macho.Type(bo.Uint32(data[12:16]))
	ncmds := bo.Uint32(data[16:20])
	sizeofcmds := bo.Uint32(data[20:24])
	cmdsEnd := uint64(machoHeaderSize64) + uint64(sizeofcmds)
	if cmdsEnd > fileLen {
		return nil, fmt.Errorf("%w: load commands 超出文件长度", ErrInvalidMachOLayout)
	}

	info := &parsedMachO64{
		bo:            bo,
		fileType:      fileType,
		ncmds:         ncmds,
		sizeofcmds:    sizeofcmds,
		minSectionOff: ^uint64(0),
	}

	trackEnd := func(off, sz uint64) {
		if sz == 0 {
			return
		}
		end := off + sz
		if end > info.maxLinkeditData {
			info.maxLinkeditData = end
		}
	}

	off := uint64(machoHeaderSize64)
	for i := uint32(0); i < ncmds; i++ {
		if off+8 > cmdsEnd {
			return nil, fmt.Errorf("%w: 第 %d 个 load command 截断", ErrInvalidMachOLayout, i)
		}
		cmd := bo.Uint32(data[off : off+4])
		cmdSize := bo.Uint32(data[off+4 : off+8])
		if cmdSize < 8 || off+uint64(cmdSize) > cmdsEnd {
			return nil, fmt.Errorf("%w: load command 0x%x 尺寸无效 (%d)", ErrInvalidMachOLayout, cmd, cmdSize)
		}

		switch cmd {
		case machoLCSegment64:
			if cmdSize < machoSegCmd64MinSize {
				return nil, fmt.Errorf("%w: LC_SEGMENT_64 长度过短 (%d)", ErrInvalidMachOLayout, cmdSize)
			}
			segName := cstringBytes(data[off+8 : off+24])
			vmAddr := bo.Uint64(data[off+24 : off+32])
			vmSize := bo.Uint64(data[off+32 : off+40])
			fileOff := bo.Uint64(data[off+40 : off+48])
			fileSz := bo.Uint64(data[off+48 : off+56])
			nsects := bo.Uint32(data[off+64 : off+68])

			if uint64(machoSegCmd64MinSize)+uint64(nsects)*machoSection64Size > uint64(cmdSize) {
				return nil, fmt.Errorf("%w: 段 %s 的 section 列表越界", ErrInvalidMachOLayout, segName)
			}
			for s := uint32(0); s < nsects; s++ {
				secOff := off + machoSegCmd64MinSize + uint64(s)*machoSection64Size
				secSize := bo.Uint64(data[secOff+40 : secOff+48])
				secFileOff := uint64(bo.Uint32(data[secOff+48 : secOff+52]))
				if secSize > 0 && secFileOff > 0 && secFileOff < info.minSectionOff {
					info.minSectionOff = secFileOff
				}
			}

			switch segName {
			case "__TEXT":
				info.textFound = true
				info.textFileOff = fileOff
				info.textFileSize = fileSz
			case "__LINKEDIT":
				info.linkeditFound = true
				info.linkeditCmdOff = off
				info.linkeditVMAddr = vmAddr
				info.linkeditVMSize = vmSize
				info.linkeditFileOff = fileOff
				info.linkeditFileSz = fileSz
			}

		case machoLCCodeSignature:
			if cmdSize != machoLinkeditCmdSize {
				return nil, fmt.Errorf("%w: LC_CODE_SIGNATURE 长度异常 (%d)", ErrInvalidMachOLayout, cmdSize)
			}
			info.hasCodeSig = true
			info.codeSigCmdOff = off
			info.codeSigDataOff = uint64(bo.Uint32(data[off+8 : off+12]))
			info.codeSigDataSize = uint64(bo.Uint32(data[off+12 : off+16]))

		case machoLCSymtab:
			if cmdSize >= 24 {
				symoff := uint64(bo.Uint32(data[off+8 : off+12]))
				nsyms := uint64(bo.Uint32(data[off+12 : off+16]))
				stroff := uint64(bo.Uint32(data[off+16 : off+20]))
				strsize := uint64(bo.Uint32(data[off+20 : off+24]))
				trackEnd(symoff, nsyms*16)
				trackEnd(stroff, strsize)
			}

		case machoLCDysymtab:
			if cmdSize >= 80 {
				indirectOff := uint64(bo.Uint32(data[off+56 : off+60]))
				nIndirect := uint64(bo.Uint32(data[off+60 : off+64]))
				extRelOff := uint64(bo.Uint32(data[off+64 : off+68]))
				nExtRel := uint64(bo.Uint32(data[off+68 : off+72]))
				locRelOff := uint64(bo.Uint32(data[off+72 : off+76]))
				nLocRel := uint64(bo.Uint32(data[off+76 : off+80]))
				trackEnd(indirectOff, nIndirect*4)
				trackEnd(extRelOff, nExtRel*8)
				trackEnd(locRelOff, nLocRel*8)
			}

		case machoLCDyldInfo, machoLCDyldInfoOnly:
			if cmdSize >= 48 {
				for _, pairOff := range []uint64{8, 16, 24, 32, 40} {
					pOff := uint64(bo.Uint32(data[off+pairOff : off+pairOff+4]))
					pSz := uint64(bo.Uint32(data[off+pairOff+4 : off+pairOff+8]))
					trackEnd(pOff, pSz)
				}
			}

		case machoLCFunctionStarts, machoLCDataInCode, machoLCDyldExportsTrie, machoLCDyldChainedFixups:
			if cmdSize >= 16 {
				dOff := uint64(bo.Uint32(data[off+8 : off+12]))
				dSz := uint64(bo.Uint32(data[off+12 : off+16]))
				trackEnd(dOff, dSz)
			}
		}

		off += uint64(cmdSize)
	}

	if !info.textFound {
		return nil, fmt.Errorf("%w: 缺少 __TEXT 段", ErrInvalidMachOLayout)
	}
	if !info.linkeditFound {
		return nil, fmt.Errorf("%w: 缺少 __LINKEDIT 段", ErrInvalidMachOLayout)
	}
	if info.linkeditFileOff > fileLen || info.linkeditFileSz > fileLen-info.linkeditFileOff {
		return nil, fmt.Errorf("%w: __LINKEDIT 文件区间越界", ErrInvalidMachOLayout)
	}
	return info, nil
}

func cstringBytes(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return string(b[:idx])
	}
	return string(b)
}

// MachOCodeSignatureOffset returns the (dataoff, datasize) of LC_CODE_SIGNATURE if present in a 64-bit Mach-O binary.
func MachOCodeSignatureOffset(machoBytes []byte) (uint64, uint64, bool, error) {
	parsed, err := parseMachO64(machoBytes)
	if err != nil {
		return 0, 0, false, err
	}
	if !parsed.hasCodeSig {
		return 0, 0, false, nil
	}
	if parsed.codeSigDataOff > uint64(len(machoBytes)) || parsed.codeSigDataSize > uint64(len(machoBytes))-parsed.codeSigDataOff {
		return 0, 0, false, fmt.Errorf("%w: LC_CODE_SIGNATURE 越界", ErrInvalidMachOSignature)
	}
	return parsed.codeSigDataOff, parsed.codeSigDataSize, true, nil
}

// MachOOverlayRegion returns the slice [0 : LC_CODE_SIGNATURE.dataoff] for a signed 64-bit Mach-O binary.
// Because EmbedMachOOverlayAndSign places alignment padding BEFORE the overlay blob, the returned slice
// terminates directly on the overlay footer with zero trailing padding bytes.
func MachOOverlayRegion(machoBytes []byte) ([]byte, bool, error) {
	if !IsMachO64(machoBytes) {
		return nil, false, nil
	}
	dataOff, dataSize, ok, err := MachOCodeSignatureOffset(machoBytes)
	if err != nil {
		return nil, false, err
	}
	if !ok {
		return nil, false, nil
	}
	if dataOff+dataSize != uint64(len(machoBytes)) {
		return nil, false, fmt.Errorf("%w: LC_CODE_SIGNATURE 未位于文件物理末尾", ErrInvalidMachOSignature)
	}
	return machoBytes[:dataOff], true, nil
}

// MachOCodeSignatureSize calculates the exact byte size of an ad-hoc EmbeddedSignature SuperBlob
// containing a SHA-256 v0x20400 CodeDirectory covering [0, codeLimit).
func MachOCodeSignatureSize(codeLimit uint64, identifier string) uint64 {
	if identifier == "" {
		identifier = DefaultMachOIdentifier
	}
	numSlots := (codeLimit + csPageSize - 1) / csPageSize
	cdirSize := uint64(csCodeDirectorySize) + uint64(len(identifier)+1) + numSlots*sha256.Size
	return uint64(csSuperBlobSize+csBlobIndexSize) + cdirSize
}

func buildAdHocSuperBlob(imageBytes []byte, identifier string, textFileOff, textFileSize uint64, isMainBinary bool) []byte {
	if identifier == "" {
		identifier = DefaultMachOIdentifier
	}
	codeLimit := uint64(len(imageBytes))
	numSlots := (codeLimit + csPageSize - 1) / csPageSize
	identOff := uint32(csCodeDirectorySize)
	hashOff := identOff + uint32(len(identifier)+1)
	cdirLen := uint64(hashOff) + numSlots*sha256.Size
	totalLen := uint64(csSuperBlobSize+csBlobIndexSize) + cdirLen

	out := make([]byte, totalLen)
	be := binary.BigEndian

	// CS_SuperBlob
	be.PutUint32(out[0:4], csMagicEmbeddedSignature)
	be.PutUint32(out[4:8], uint32(totalLen))
	be.PutUint32(out[8:12], 1)

	// CS_BlobIndex[0] -> CodeDirectory
	be.PutUint32(out[12:16], csSlotCodeDirectory)
	be.PutUint32(out[16:20], csSuperBlobSize+csBlobIndexSize)

	// CS_CodeDirectory (v0x20400)
	cd := out[csSuperBlobSize+csBlobIndexSize:]
	be.PutUint32(cd[0:4], csMagicCodeDirectory)
	be.PutUint32(cd[4:8], uint32(cdirLen))
	be.PutUint32(cd[8:12], csCodeDirectoryVersion)
	be.PutUint32(cd[12:16], csFlagAdHoc)
	be.PutUint32(cd[16:20], hashOff)
	be.PutUint32(cd[20:24], identOff)
	be.PutUint32(cd[24:28], 0) // nSpecialSlots
	be.PutUint32(cd[28:32], uint32(numSlots))
	if codeLimit <= 0xffffffff {
		be.PutUint32(cd[32:36], uint32(codeLimit))
		be.PutUint64(cd[56:64], 0)
	} else {
		be.PutUint32(cd[32:36], 0)
		be.PutUint64(cd[56:64], codeLimit)
	}
	cd[36] = sha256.Size
	cd[37] = csHashTypeSHA256
	cd[38] = 0 // platform
	cd[39] = csPageSizeBits
	be.PutUint32(cd[40:44], 0) // spare2
	be.PutUint32(cd[44:48], 0) // scatterOffset
	be.PutUint32(cd[48:52], 0) // teamOffset
	be.PutUint32(cd[52:56], 0) // spare3
	be.PutUint64(cd[64:72], textFileOff)
	be.PutUint64(cd[72:80], textFileSize)
	if isMainBinary {
		be.PutUint64(cd[80:88], csExecSegMainBinary)
	} else {
		be.PutUint64(cd[80:88], 0)
	}

	// Null-terminated identifier string
	copy(cd[identOff:], identifier)
	cd[identOff+uint32(len(identifier))] = 0

	// 4 KiB page SHA-256 code slots covering [0, codeLimit)
	slotPos := uint64(hashOff)
	for off := uint64(0); off < codeLimit; off += csPageSize {
		end := off + csPageSize
		if end > codeLimit {
			end = codeLimit
		}
		sum := sha256.Sum256(imageBytes[off:end])
		copy(cd[slotPos:slotPos+sha256.Size], sum[:])
		slotPos += sha256.Size
	}

	return out
}

// EmbedMachOOverlayAndSign injects overlayBlob into __LINKEDIT immediately prior to LC_CODE_SIGNATURE,
// aligns LC_CODE_SIGNATURE.dataoff to 16 bytes by placing alignment padding BEFORE overlayBlob (so the
// slice [0 : dataoff] ends directly at overlayBlob's final byte), updates __LINKEDIT.filesize,
// __LINKEDIT.vmsize (aligned to 16 KiB), and LC_CODE_SIGNATURE, and writes a fresh ad-hoc SHA-256
// CodeDirectory signature at physical EOF.
//
// Pure Go implementation: requires no external codesign binary and runs identically on Windows, Linux, and macOS.
func EmbedMachOOverlayAndSign(machoBytes, overlayBlob []byte, identifier string) ([]byte, error) {
	parsed, err := parseMachO64(machoBytes)
	if err != nil {
		return nil, err
	}
	id := strings.TrimSpace(identifier)
	if id == "" {
		id = DefaultMachOIdentifier
	}
	if strings.ContainsRune(id, 0) {
		return nil, fmt.Errorf("%w: 签名标识符包含非法空字节", ErrInvalidMachOSignature)
	}

	fileLen := uint64(len(machoBytes))
	var baseEnd uint64
	var csCmdOff uint64
	addNewCodeSigCmd := false

	if parsed.hasCodeSig {
		if parsed.codeSigDataOff < parsed.linkeditFileOff {
			return nil, fmt.Errorf("%w: LC_CODE_SIGNATURE.dataoff 位于 __LINKEDIT 之前", ErrInvalidMachOLayout)
		}
		if parsed.codeSigDataOff+parsed.codeSigDataSize != fileLen {
			return nil, fmt.Errorf("%w: 原 LC_CODE_SIGNATURE 未位于文件末尾 (off=%d size=%d len=%d)",
				ErrInvalidMachOLayout, parsed.codeSigDataOff, parsed.codeSigDataSize, fileLen)
		}
		if parsed.maxLinkeditData > parsed.codeSigDataOff {
			return nil, fmt.Errorf("%w: 存在位于原签名之后的 __LINKEDIT 数据表", ErrInvalidMachOLayout)
		}
		baseEnd = parsed.codeSigDataOff
		csCmdOff = parsed.codeSigCmdOff
	} else {
		if parsed.linkeditFileOff+parsed.linkeditFileSz != fileLen {
			return nil, fmt.Errorf("%w: __LINKEDIT 段未位于文件末尾", ErrInvalidMachOLayout)
		}
		cmdsEnd := uint64(machoHeaderSize64) + uint64(parsed.sizeofcmds)
		if cmdsEnd+machoLinkeditCmdSize > parsed.minSectionOff || cmdsEnd+machoLinkeditCmdSize > fileLen {
			return nil, fmt.Errorf("%w: Mach-O 头部缺少插入 LC_CODE_SIGNATURE 的空闲空间", ErrInvalidMachOLayout)
		}
		baseEnd = fileLen
		csCmdOff = cmdsEnd
		addNewCodeSigCmd = true
	}

	// Place 0..15 bytes of zero padding BEFORE overlayBlob so that:
	//   newDataOff = baseEnd + prePad + len(overlayBlob)
	// is 16-byte aligned AND out[:newDataOff] ends directly on overlayBlob with zero trailing padding.
	overlayLen := uint64(len(overlayBlob))
	newDataOff := alignUp64(baseEnd+overlayLen, machoCodeSigAlign)
	prePad := newDataOff - baseEnd - overlayLen

	if newDataOff > 0xffffffff {
		return nil, fmt.Errorf("%w: 注入后 LC_CODE_SIGNATURE.dataoff 超出 uint32 上限", ErrInvalidMachOLayout)
	}
	sigSize := MachOCodeSignatureSize(newDataOff, id)
	if sigSize > 0xffffffff {
		return nil, fmt.Errorf("%w: 生成的签名长度超出 uint32 上限", ErrInvalidMachOSignature)
	}

	finalSize := newDataOff + sigSize
	newLinkeditFilesz := finalSize - parsed.linkeditFileOff
	newLinkeditVmsize := alignUp64(newLinkeditFilesz, machoLinkeditVMPageAlign)

	out := make([]byte, finalSize)
	copy(out[:baseEnd], machoBytes[:baseEnd])
	// out[baseEnd : baseEnd+prePad] is already zero-filled.
	copy(out[baseEnd+prePad:newDataOff], overlayBlob)

	bo := parsed.bo
	if addNewCodeSigCmd {
		bo.PutUint32(out[16:20], parsed.ncmds+1)
		bo.PutUint32(out[20:24], parsed.sizeofcmds+machoLinkeditCmdSize)
		bo.PutUint32(out[csCmdOff:csCmdOff+4], machoLCCodeSignature)
		bo.PutUint32(out[csCmdOff+4:csCmdOff+8], machoLinkeditCmdSize)
	}

	// Patch Mach-O header load commands BEFORE hashing [0, newDataOff).
	bo.PutUint64(out[parsed.linkeditCmdOff+32:parsed.linkeditCmdOff+40], newLinkeditVmsize)
	bo.PutUint64(out[parsed.linkeditCmdOff+48:parsed.linkeditCmdOff+56], newLinkeditFilesz)
	bo.PutUint32(out[csCmdOff+8:csCmdOff+12], uint32(newDataOff))
	bo.PutUint32(out[csCmdOff+12:csCmdOff+16], uint32(sigSize))

	isMain := parsed.fileType == macho.TypeExec
	sigBlob := buildAdHocSuperBlob(out[:newDataOff], id, parsed.textFileOff, parsed.textFileSize, isMain)
	if uint64(len(sigBlob)) != sigSize {
		return nil, fmt.Errorf("%w: 内部签名尺寸不一致 (%d != %d)", ErrInvalidMachOSignature, len(sigBlob), sigSize)
	}
	copy(out[newDataOff:], sigBlob)
	return out, nil
}

// VerifyMachOAdHocSignature performs an offline pure-Go verification of a 64-bit Mach-O binary's
// __LINKEDIT layout, LC_CODE_SIGNATURE EOF placement, CodeDirectory header fields, and every 4 KiB
// SHA-256 page hash slot.
func VerifyMachOAdHocSignature(machoBytes []byte) (*MachOCodeSignatureInfo, error) {
	parsed, err := parseMachO64(machoBytes)
	if err != nil {
		return nil, err
	}
	if !parsed.hasCodeSig {
		return nil, fmt.Errorf("%w: 缺少 LC_CODE_SIGNATURE", ErrInvalidMachOSignature)
	}
	fileLen := uint64(len(machoBytes))
	if parsed.codeSigDataOff%machoCodeSigAlign != 0 {
		return nil, fmt.Errorf("%w: dataoff (%d) 未按 16 字节对齐", ErrInvalidMachOSignature, parsed.codeSigDataOff)
	}
	if parsed.codeSigDataOff > fileLen || parsed.codeSigDataSize != fileLen-parsed.codeSigDataOff {
		return nil, fmt.Errorf("%w: 签名未位于文件物理末尾 (dataoff=%d, datasize=%d, filesize=%d)",
			ErrInvalidMachOSignature, parsed.codeSigDataOff, parsed.codeSigDataSize, fileLen)
	}
	if parsed.linkeditFileOff > fileLen || parsed.linkeditFileSz != fileLen-parsed.linkeditFileOff {
		return nil, fmt.Errorf("%w: __LINKEDIT 未覆盖至文件物理末尾", ErrInvalidMachOSignature)
	}
	if parsed.linkeditVMSize < parsed.linkeditFileSz {
		return nil, fmt.Errorf("%w: __LINKEDIT.vmsize (%d) 小于 filesize (%d)",
			ErrInvalidMachOSignature, parsed.linkeditVMSize, parsed.linkeditFileSz)
	}

	sig := machoBytes[parsed.codeSigDataOff:]
	if len(sig) < csSuperBlobSize {
		return nil, fmt.Errorf("%w: SuperBlob 过短", ErrInvalidMachOSignature)
	}
	be := binary.BigEndian
	if be.Uint32(sig[0:4]) != csMagicEmbeddedSignature {
		return nil, fmt.Errorf("%w: SuperBlob magic 无效", ErrInvalidMachOSignature)
	}
	sbLen := uint64(be.Uint32(sig[4:8]))
	sbCount := be.Uint32(sig[8:12])
	if sbLen > uint64(len(sig)) || uint64(csSuperBlobSize)+uint64(sbCount)*csBlobIndexSize > sbLen {
		return nil, fmt.Errorf("%w: SuperBlob 长度或索引越界", ErrInvalidMachOSignature)
	}

	var cdOff uint64
	foundCD := false
	for i := uint32(0); i < sbCount; i++ {
		idx := uint64(csSuperBlobSize) + uint64(i)*csBlobIndexSize
		slotType := be.Uint32(sig[idx : idx+4])
		blobOff := uint64(be.Uint32(sig[idx+4 : idx+8]))
		if slotType == csSlotCodeDirectory {
			cdOff = blobOff
			foundCD = true
			break
		}
	}
	if !foundCD || cdOff+csCodeDirectorySize > sbLen {
		return nil, fmt.Errorf("%w: 缺少有效 CodeDirectory", ErrInvalidMachOSignature)
	}

	cd := sig[cdOff:]
	if be.Uint32(cd[0:4]) != csMagicCodeDirectory {
		return nil, fmt.Errorf("%w: CodeDirectory magic 无效", ErrInvalidMachOSignature)
	}
	cdLen := uint64(be.Uint32(cd[4:8]))
	if cdLen < csCodeDirectorySize || cdOff+cdLen > sbLen {
		return nil, fmt.Errorf("%w: CodeDirectory 长度无效", ErrInvalidMachOSignature)
	}
	cd = cd[:cdLen]

	version := be.Uint32(cd[8:12])
	flags := be.Uint32(cd[12:16])
	hashOff := uint64(be.Uint32(cd[16:20]))
	identOff := uint64(be.Uint32(cd[20:24]))
	nCodeSlots := be.Uint32(cd[28:32])
	codeLimit32 := uint64(be.Uint32(cd[32:36]))
	hashSize := cd[36]
	hashType := cd[37]
	pageSizeBits := cd[39]
	codeLimit64 := be.Uint64(cd[56:64])
	execSegBase := be.Uint64(cd[64:72])
	execSegLimit := be.Uint64(cd[72:80])
	execSegFlags := be.Uint64(cd[80:88])

	codeLimit := codeLimit32
	if codeLimit == 0 && codeLimit64 > 0 {
		codeLimit = codeLimit64
	}
	if codeLimit != parsed.codeSigDataOff {
		return nil, fmt.Errorf("%w: codeLimit (%d) 与 dataoff (%d) 不一致",
			ErrInvalidMachOSignature, codeLimit, parsed.codeSigDataOff)
	}
	if hashType != csHashTypeSHA256 || hashSize != sha256.Size {
		return nil, fmt.Errorf("%w: 仅支持 SHA-256 CodeDirectory (got type=%d size=%d)",
			ErrInvalidMachOSignature, hashType, hashSize)
	}
	if pageSizeBits == 0 || pageSizeBits > 20 {
		return nil, fmt.Errorf("%w: pageSizeBits (%d) 无效", ErrInvalidMachOSignature, pageSizeBits)
	}
	pageSz := uint64(1) << pageSizeBits
	expectedSlots := (codeLimit + pageSz - 1) / pageSz
	if uint64(nCodeSlots) != expectedSlots {
		return nil, fmt.Errorf("%w: nCodeSlots (%d) 与预期 (%d) 不一致",
			ErrInvalidMachOSignature, nCodeSlots, expectedSlots)
	}
	if identOff >= cdLen {
		return nil, fmt.Errorf("%w: identOffset 越界", ErrInvalidMachOSignature)
	}
	nul := bytes.IndexByte(cd[identOff:], 0)
	if nul < 0 {
		return nil, fmt.Errorf("%w: identifier 缺少 NUL 终止符", ErrInvalidMachOSignature)
	}
	ident := string(cd[identOff : identOff+uint64(nul)])

	if hashOff+uint64(nCodeSlots)*sha256.Size > cdLen {
		return nil, fmt.Errorf("%w: 哈希槽区间越界", ErrInvalidMachOSignature)
	}
	if execSegBase != parsed.textFileOff || execSegLimit != parsed.textFileSize {
		return nil, fmt.Errorf("%w: execSeg (%d,%d) 与 __TEXT (%d,%d) 不一致",
			ErrInvalidMachOSignature, execSegBase, execSegLimit, parsed.textFileOff, parsed.textFileSize)
	}

	for i := uint64(0); i < uint64(nCodeSlots); i++ {
		pageStart := i * pageSz
		pageEnd := pageStart + pageSz
		if pageEnd > codeLimit {
			pageEnd = codeLimit
		}
		got := sha256.Sum256(machoBytes[pageStart:pageEnd])
		slotStart := hashOff + i*sha256.Size
		want := cd[slotStart : slotStart+sha256.Size]
		if subtle.ConstantTimeCompare(got[:], want) != 1 {
			return nil, fmt.Errorf("%w: 第 %d 页 (offset 0x%x) SHA-256 哈希不匹配",
				ErrInvalidMachOSignature, i, pageStart)
		}
	}

	return &MachOCodeSignatureInfo{
		DataOff:      parsed.codeSigDataOff,
		DataSize:     parsed.codeSigDataSize,
		Version:      version,
		Flags:        flags,
		Identifier:   ident,
		CodeLimit:    codeLimit,
		PageSize:     uint32(pageSz),
		NumCodeSlots: nCodeSlots,
		ExecSegBase:  execSegBase,
		ExecSegLimit: execSegLimit,
		ExecSegFlags: execSegFlags,
		CDHashSHA256: sha256.Sum256(cd),
	}, nil
}

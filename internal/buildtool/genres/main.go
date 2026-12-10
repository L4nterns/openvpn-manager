package main

import (
	"bytes"
	"flag"
	"fmt"
	"image/png"
	"os"
	"path/filepath"

	"github.com/tc-hib/winres"
	"github.com/tc-hib/winres/version"

	appver "ovpn-manager/internal/version"
)

const (
	// AppIconResourceID matches go-webview2 WindowOptions.IconId = 1.
	AppIconResourceID winres.ID = 1
	langZhCN          uint16    = 0x0804
)

type ResourceSpec struct {
	Variant          IconVariant
	ProductName      string
	FileDescription  string
	OriginalFilename string
	InternalName     string
	CompanyName      string
	LegalCopyright   string
	RequireAdmin     bool
}

func SpecForVariant(variant IconVariant) (ResourceSpec, error) {
	switch variant {
	case VariantServer:
		return ResourceSpec{
			Variant:          VariantServer,
			ProductName:      appver.ServerProductName,
			FileDescription:  appver.ServerProductName,
			OriginalFilename: appver.ServerBinaryName + ".exe",
			InternalName:     appver.ServerBinaryName,
			CompanyName:      appver.ServerProductName,
			LegalCopyright:   "Copyright (C) 2026",
			RequireAdmin:     false,
		}, nil
	case VariantClient:
		return ResourceSpec{
			Variant:          VariantClient,
			ProductName:      appver.ClientProductName,
			FileDescription:  appver.ClientProductName,
			OriginalFilename: appver.ClientBinaryName + ".exe",
			InternalName:     appver.ClientBinaryName,
			CompanyName:      appver.ServerProductName,
			LegalCopyright:   "Copyright (C) 2026",
			RequireAdmin:     false,
		}, nil
	default:
		return ResourceSpec{}, fmt.Errorf("unsupported variant %q (expected server or client)", variant)
	}
}

func BuildResourceSet(spec ResourceSpec) (*winres.ResourceSet, error) {
	rs := &winres.ResourceSet{}

	icon, err := winres.NewIconFromImages(RenderShieldIconSet(spec.Variant))
	if err != nil {
		return nil, fmt.Errorf("create icon group: %w", err)
	}
	if err := rs.SetIcon(AppIconResourceID, icon); err != nil {
		return nil, fmt.Errorf("set icon resource: %w", err)
	}

	execLevel := winres.AsInvoker
	if spec.RequireAdmin {
		execLevel = winres.RequireAdministrator
	}
	rs.SetManifest(winres.AppManifest{
		Description:         spec.FileDescription,
		Compatibility:       winres.Win10AndAbove,
		ExecutionLevel:      execLevel,
		DPIAwareness:        winres.DPIPerMonitorV2,
		LongPathAware:       true,
		UseCommonControlsV6: true,
	})

	vi := version.Info{
		FileVersion:    [4]uint16{1, 0, 0, 0},
		ProductVersion: [4]uint16{1, 0, 0, 0},
		Type:           version.App,
	}
	fields := map[string]string{
		version.CompanyName:      spec.CompanyName,
		version.FileDescription:  spec.FileDescription,
		version.FileVersion:      appver.Version + ".0",
		version.InternalName:     spec.InternalName,
		version.LegalCopyright:   spec.LegalCopyright,
		version.OriginalFilename: spec.OriginalFilename,
		version.ProductName:      spec.ProductName,
		version.ProductVersion:   appver.Version,
	}
	for k, v := range fields {
		if err := vi.Set(langZhCN, k, v); err != nil {
			return nil, fmt.Errorf("set version field %s: %w", k, err)
		}
	}
	rs.SetVersionInfo(vi)
	return rs, nil
}

func GenerateSYSOBytes(spec ResourceSpec) ([]byte, error) {
	rs, err := BuildResourceSet(spec)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := rs.WriteObject(&buf, winres.ArchAMD64); err != nil {
		return nil, fmt.Errorf("write COFF object: %w", err)
	}
	return buf.Bytes(), nil
}

func writeFileEnsureDir(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func main() {
	variantFlag := flag.String("variant", "server", "resource variant: server or client")
	outPath := flag.String("out", "", "output .syso path (required)")
	pngOut := flag.String("png-out", "", "optional 256x256 PNG icon output path")
	requireAdmin := flag.Bool("require-admin", false, "embed requireAdministrator manifest instead of asInvoker")
	flag.Parse()

	if *outPath == "" {
		fmt.Fprintln(os.Stderr, "genres: -out is required")
		os.Exit(2)
	}

	spec, err := SpecForVariant(IconVariant(*variantFlag))
	if err != nil {
		fmt.Fprintf(os.Stderr, "genres: %v\n", err)
		os.Exit(1)
	}
	spec.RequireAdmin = *requireAdmin

	sysoBytes, err := GenerateSYSOBytes(spec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "genres: %v\n", err)
		os.Exit(1)
	}
	if err := writeFileEnsureDir(*outPath, sysoBytes); err != nil {
		fmt.Fprintf(os.Stderr, "genres: write %s: %v\n", *outPath, err)
		os.Exit(1)
	}

	if *pngOut != "" {
		var pngBuf bytes.Buffer
		if err := png.Encode(&pngBuf, RenderShieldIcon(spec.Variant, 256)); err != nil {
			fmt.Fprintf(os.Stderr, "genres: encode png: %v\n", err)
			os.Exit(1)
		}
		if err := writeFileEnsureDir(*pngOut, pngBuf.Bytes()); err != nil {
			fmt.Fprintf(os.Stderr, "genres: write %s: %v\n", *pngOut, err)
			os.Exit(1)
		}
	}

	fmt.Printf("genres: wrote %s (%d bytes, variant=%s, version=%s)\n", *outPath, len(sysoBytes), spec.Variant, appver.Version)
}

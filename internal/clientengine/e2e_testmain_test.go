package clientengine

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"ovpn-manager/internal/authverify"
)

// TestMain dispatches E2E subprocess hooks so the compiled test binary doubles as
// OpenVPN's auth-verify / auth-evict helper and macOS SIGKILL orphan-test holder.
func TestMain(m *testing.M) {
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "--e2e-auth-check":
			if len(os.Args) < 4 {
				os.Exit(1)
			}
			wantRaw, err1 := os.ReadFile(os.Args[2])
			gotRaw, err2 := os.ReadFile(os.Args[3])
			if err1 != nil || err2 != nil {
				os.Exit(1)
			}
			wantLines := strings.Split(strings.ReplaceAll(string(wantRaw), "\r\n", "\n"), "\n")
			gotLines := strings.Split(strings.ReplaceAll(string(gotRaw), "\r\n", "\n"), "\n")
			if len(wantLines) >= 2 && len(gotLines) >= 2 && wantLines[0] == gotLines[0] && wantLines[1] == gotLines[1] {
				os.Exit(0)
			}
			os.Exit(1)
		case authverify.Subcommand:
			os.Exit(authverify.Run(os.Args[2:], nil))
		case authverify.EvictSubcommand:
			os.Exit(authverify.RunEvict(os.Args[2:]))
		case "--e2e-darwin-mgmt-holder":
			os.Exit(runDarwinMgmtHolderHelper(os.Args[2:]))
		}
	}
	os.Exit(m.Run())
}

type e2ePKI struct {
	caCertPEM     string
	serverCertPEM string
	serverKeyPEM  string
	tlsCryptPEM   string
}

func generateE2EPKI(t *testing.T) e2ePKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "OpenVPN-E2E-CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "OpenVPN-E2E-Server"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		t.Fatal(err)
	}

	rawStatic := make([]byte, 256)
	if _, err := rand.Read(rawStatic); err != nil {
		t.Fatal(err)
	}
	var taBuf bytes.Buffer
	taBuf.WriteString("-----BEGIN OpenVPN Static key V1-----\n")
	hexKey := hex.EncodeToString(rawStatic)
	for i := 0; i < len(hexKey); i += 32 {
		taBuf.WriteString(hexKey[i:i+32] + "\n")
	}
	taBuf.WriteString("-----END OpenVPN Static key V1-----\n")

	return e2ePKI{
		caCertPEM:     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		serverCertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})),
		serverKeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER})),
		tlsCryptPEM:   taBuf.String(),
	}
}

func allocateFreeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}

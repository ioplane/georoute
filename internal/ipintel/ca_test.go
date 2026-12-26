package ipintel

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func generateTestCAPEM(t *testing.T) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "georoute-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestParseBlocklistNames(t *testing.T) {
	t.Parallel()
	for _, valid := range []string{"", "default", "default,abuse+v1", "a.b-c_1"} {
		got, err := ParseBlocklistNames(valid)
		if err != nil {
			t.Fatalf("valid blocklists %q rejected: %v", valid, err)
		}
		if valid == "" && got != nil {
			t.Fatalf("empty blocklists got %v, want nil", got)
		}
	}
	for _, invalid := range []string{",default", "default,", "default,default", "bad name", "-lead"} {
		_, err := ParseBlocklistNames(invalid)
		if !errors.Is(err, ErrInvalidBlocklistName) {
			t.Fatalf("invalid blocklists %q got %v, want ErrInvalidBlocklistName", invalid, err)
		}
	}
}

func TestLoadCertPoolStrictPEMAndSymlinkRejection(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	data := generateTestCAPEM(t)

	pool, err := LoadCertPool("")
	if err != nil || pool != nil {
		t.Fatalf("empty CA path got (%v, %v), want (nil, nil)", pool, err)
	}

	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, data, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}
	if _, err := LoadCertPool(caFile); err != nil {
		t.Fatalf("valid CA rejected: %v", err)
	}

	trailingPath := filepath.Join(dir, "trailing.pem")
	trailing := append(bytes.Clone(data), "trailing-garbage"...)
	if err := os.WriteFile(trailingPath, trailing, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCertPool(trailingPath); !errors.Is(err, ErrInvalidCAFile) {
		t.Fatalf("trailing garbage got %v, want ErrInvalidCAFile", err)
	}

	linkPath := filepath.Join(dir, "link.pem")
	if err := os.Symlink(caFile, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCertPool(linkPath); !errors.Is(err, ErrInvalidCAFile) {
		t.Fatalf("symlink got %v, want ErrInvalidCAFile", err)
	}

	leadingPath := filepath.Join(dir, "leading.pem")
	leading := append([]byte("leading-garbage\n"), data...)
	if err := os.WriteFile(leadingPath, leading, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCertPool(leadingPath); !errors.Is(err, ErrInvalidCAFile) {
		t.Fatalf("leading garbage got %v, want ErrInvalidCAFile", err)
	}

	emptyPath := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(emptyPath, []byte("  \n\t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCertPool(emptyPath); !errors.Is(err, ErrInvalidCAFile) {
		t.Fatalf("empty PEM got %v, want ErrInvalidCAFile", err)
	}

	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(keyPath, []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCertPool(keyPath); !errors.Is(err, ErrInvalidCAFile) {
		t.Fatalf("non-certificate PEM got %v, want ErrInvalidCAFile", err)
	}

	bigPath := filepath.Join(dir, "big.pem")
	if err := os.WriteFile(bigPath, bytes.Repeat([]byte(" "), MaxCAFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCertPool(bigPath); !errors.Is(err, ErrInvalidCAFile) {
		t.Fatalf("oversized PEM got %v, want ErrInvalidCAFile", err)
	}
}

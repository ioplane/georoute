package main

import (
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestRealMainVersionAndDryRun(t *testing.T) {
	if code := realMain([]string{"--version"}); code != 0 {
		t.Fatalf("realMain(--version) = %d, want 0", code)
	}
	if code := realMain([]string{"--unknown-flag"}); code != 2 {
		t.Fatalf("realMain(--unknown-flag) = %d, want 2", code)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"status":"ok","data":{"resources":{"ipv4":["192.0.2.0/24"],"ipv6":["2001:db8::/32"]}}}`)
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(ca, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", ca)
	code := realMain([]string{
		"--dry-run",
		"--country=RU",
		"--feed-url=" + srv.URL,
		"--lock-file=" + filepath.Join(dir, "lock"),
		"--cache-file=" + filepath.Join(dir, "cache.json.gz"),
		"--last-success-file=" + filepath.Join(dir, "last-success"),
		"--frr-conf=" + filepath.Join(dir, "frr.conf"),
	})
	if code != 0 {
		t.Fatalf("realMain(--dry-run) = %d, want 0", code)
	}
}

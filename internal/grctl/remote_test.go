package grctl

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/ioplane/georoute/internal/controlplane/client"
)

func remoteServer(t *testing.T, dir string, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	t.Setenv("GRCTL_CA_FILE", file(t, dir, "ca", string(cert)))
	t.Setenv("GRCTL_ENDPOINT", srv.URL)
	t.Setenv("GRCTL_PRINCIPAL", "alice")
	t.Setenv("GRCTL_KEY_ID", "key")
	t.Setenv("GRCTL_AUDIENCE", "test")
	t.Setenv("GRCTL_COUNTRY", "NO")
	return srv
}

func encryptedIdentity(t *testing.T, dir string) string {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	public, err := ssh.NewPublicKey(pub)
	check(t, err)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(key, "", []byte("test"))
	check(t, err)
	raw := string(pem.EncodeToMemory(block))
	raw = strings.Replace(raw, "\n", strings.Repeat(" ", 65536-len(raw))+"\n", 1)
	path := file(t, dir, "identity", raw)
	t.Setenv("GRCTL_IDENTITY_FILE", path)
	t.Setenv("GRCTL_IDENTITY_FINGERPRINT", ssh.FingerprintSHA256(public))
	return path
}

func TestPrompt(t *testing.T) {
	defer goleak.VerifyNone(t)
	dir := setup(t)
	var calls atomic.Int32
	srv := remoteServer(t, dir, func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		states := []string{"accepted", "running", "succeeded"}
		if n > 3 || r.Header.Get("X-Georoute-Signature") == "" {
			t.Error("unexpected request")
			return
		}
		if _, err := fmt.Fprintf(w, `{"country":"NO","target":"file","dry_run":false,"accepted_at":"2026-12-28T12:00:00Z","state":"%s","run_id":"0b0f1c52-6a53-4f3f-8f0e-2d1c3b4a5968"}`, states[n-1]); err != nil {
			t.Error(err)
		}
	})
	defer srv.Close()
	path := encryptedIdentity(t, dir)
	var out, stderr bytes.Buffer
	prompts := 0
	pass := []byte("test")
	cli := commandLine{out: &out, stderr: &stderr, prompt: func(context.Context) ([]byte, error) { prompts++; return pass, nil }}
	code := cli.run(t.Context(), []string{"run", "--wait", "--reason=test", "--target=file"})
	if code != 0 || prompts != 1 || calls.Load() != 3 ||
		!strings.Contains(out.String(), "succeeded") || !bytes.Equal(pass, make([]byte, 4)) {
		t.Fatal(code, prompts, calls.Load(), stderr.String())
	}
	cli.prompt = func(ctx context.Context) ([]byte, error) { prompts++; <-ctx.Done(); return nil, ctx.Err() }
	if code = cli.run(t.Context(), []string{"health", "--timeout=1s"}); code != 5 || prompts != 2 || calls.Load() != 3 {
		t.Fatal(code, prompts)
	}
	raw, err := os.ReadFile(path)
	check(t, err)
	file(t, dir, "identity", strings.Replace(string(raw), "\n", " \n", 1))
	invoke(t, 2, "health")
}

func TestCredentialLimits(t *testing.T) {
	dir := setup(t)
	srv := remoteServer(t, dir, func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.WriteString(w, `{"live":true,"ready":true,"checked_at":"2026-12-28T12:00:00Z"}`); err != nil {
			t.Error(err)
		}
	})
	defer srv.Close()
	key, err := x509.MarshalPKCS8PrivateKey(srv.TLS.Certificates[0].PrivateKey)
	check(t, err)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	t.Setenv("GRCTL_AUTH", "automation")
	files := []struct {
		name, content string
		size          int
	}{
		{"CONFIG", "version=1\n", 65536},
		{"CA_FILE", cert, 262144},
		{"CLIENT_CERT_FILE", cert, 65536},
		{"CLIENT_KEY_FILE", keyPEM, 65536},
		{"HMAC_KEY_FILE", strings.Repeat("01", 32) + "\n", 65},
	}
	for _, tc := range files {
		data := tc.content + strings.Repeat(" ", tc.size-len(tc.content))
		t.Setenv("GRCTL_"+tc.name, file(t, dir, tc.name, data))
	}
	invoke(t, 0, "health")
	for _, tc := range files {
		t.Run(tc.name, func(t *testing.T) {
			path := os.Getenv("GRCTL_" + tc.name)
			raw, e := os.ReadFile(path)
			check(t, e)
			file(t, dir, tc.name, string(raw)+" ")
			invoke(t, 2, "health")
			check(t, os.Truncate(path, int64(tc.size)))
		})
	}
}

func TestPublicKeyLimit(t *testing.T) {
	dir := t.TempDir()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	key, err := ssh.NewPublicKey(pub)
	check(t, err)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + " é"
	line += strings.Repeat("x", 4096-len(line))
	got, err := ReadPublicKey(file(t, dir, "pub", line))
	check(t, err)
	if got != line {
		t.Fatal("truncated key")
	}
	for _, bad := range []string{line + "x", line[:4095] + "\xff", "invalid"} {
		_, err = ReadPublicKey(file(t, dir, "pub", bad))
		if client.Classify(err).Code != 2 {
			t.Fatal(err)
		}
	}
}

func TestInvalidSuccess(t *testing.T) {
	dir := setup(t)
	t.Setenv("GRCTL_AUTH", "automation")
	t.Setenv("GRCTL_HMAC_KEY_FILE", file(t, dir, "key", strings.Repeat("01", 32)))
	for _, tc := range []struct{ command, body string }{
		{"health", `{"live":true,"ready":false,"checked_at":"2026-12-28T12:00:00.123Z"}`},
		{"health", ""},
		{"health", "{}"},
		{"health", "{"},
		{"health", `{"items":[]}`},
		{"health", `{"live":0,"ready":true,"checked_at":"2026-12-28T12:00:00Z"}`},
		{"auth whoami", `{"items":[]}`},
		{"auth test", `{"principal":"alice","roles":[],"key_id":"key","auth_scheme":"ed25519","audience":"test"}`},
		{"status", `{"items":null}`},
		{"targets list", `{"items":[{}]}`},
		{"targets show file", `{"target":"file"}`},
		{"breaker list", `{"items":{}}`},
		{"breaker show NO/file/default/ipv4/aggregate", `{"key":{}}`},
		{"prefixes", `{"items":[]}`},
		{"run --target=file --reason=test", `{"state":"accepted"}`},
	} {
		t.Run(tc.command, func(t *testing.T) {
			srv := remoteServer(t, dir, func(w http.ResponseWriter, _ *http.Request) {
				if _, err := io.WriteString(w, tc.body); err != nil {
					t.Error(err)
				}
			})
			defer srv.Close()
			invoke(t, 1, strings.Fields(tc.command)...)
		})
	}
}

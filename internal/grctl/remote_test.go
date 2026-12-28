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
	"time"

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
	t.Setenv("GRCTL_ENDPOINT", strings.Replace(srv.URL, "https://", "grpcs://", 1))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if code = cli.run(ctx, []string{"watch", "--timeout=1s"}); code != 5 || prompts != 3 || ctx.Err() != nil {
		t.Fatal(code, prompts, ctx.Err())
	}
	t.Setenv("GRCTL_ENDPOINT", srv.URL)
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

func TestAdminCommands(t *testing.T) {
	defer goleak.VerifyNone(t)
	dir := setup(t)
	const id = "0b0f1c52-6a53-4f3f-8f0e-2d1c3b4a5968"
	const key = `{"key_id":"key","principal":"alice","auth_scheme":"hkdf-hmac-sha256","state":"active","role":"viewer","created_at":"2026-12-28T00:00:00Z"}`
	digest := strings.Repeat("a", 64)
	srv := remoteServer(t, dir, func(w http.ResponseWriter, r *http.Request) {
		data := key
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if r.Method == http.MethodPost && r.Header.Get("Idempotency-Key") == "" {
			t.Error("missing retry key")
		}
		switch {
		case strings.Contains(string(body), `"reason":"deny"`):
			w.WriteHeader(http.StatusForbidden)
			data = `{"reason":"SOD_SAME_PRINCIPAL","detail":"denied"}`
		case strings.Contains(string(body), `"reason":"reuse"`):
			w.WriteHeader(http.StatusConflict)
			data = `{"reason":"IDEMPOTENCY_KEY_REUSED","detail":"conflict"}`
		case strings.Contains(string(body), `"reason":"fail"`):
			w.WriteHeader(http.StatusInternalServerError)
		case strings.Contains(string(body), `"reason":"timeout"`):
			w.WriteHeader(http.StatusGatewayTimeout)
		case r.URL.Path == "/v1/audit":
			q := r.URL.Query()
			if q.Get("actor") != "alice" || q.Get("action") != "keys revoke" || q.Get("cursor") != "abc" || q.Get("limit") != "15" || q.Get("since") != "2026-01-01T00:00:00Z" || q.Get("until") == "" {
				t.Error(q)
			}
			data = `{"items":[],"next_cursor":"more"}`
		case r.URL.Path == "/v1/keys" && r.Method == http.MethodGet:
			data = `{"items":[` + key + `],"next_cursor":"more"}`
		case strings.HasPrefix(r.URL.Path, "/v1/breaker/overrides"):
			data = `{"request_id":"` + id + `","key":{"country":"NO","target":"file","instance":"default","family":"ipv4","policy":"aggregate"},"state":"pending","candidate_sha256":"` + digest + `","requested_by":"alice","request_reason":"test","requested_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:15:00Z"}`
		case r.URL.Path == "/v1/keys", r.URL.Path == "/v1/key-requests/"+id+"/approve", r.URL.Path == "/v1/keys/key/revoke":
		default:
			t.Error(r.URL)
		}
		if _, err = w.Write([]byte(data)); err != nil {
			t.Error(err)
		}
	})
	defer srv.Close()
	t.Setenv("GRCTL_AUTH", "automation")
	t.Setenv("GRCTL_HMAC_KEY_FILE", file(t, dir, "master", strings.Repeat("01", 32)))
	out, stderr := invoke(t, 0, "audit", "--since=2026-01-01T05:00:00+05:00", "--until=2026-12-01T00:00:00Z", "--actor=alice", "--action=keys revoke", "--limit=15", "--page-token=abc", "-ojson")
	if stderr != "" || !strings.Contains(out, `"next_cursor":"more"`) {
		t.Fatal(out)
	}
	invoke(t, 0, "keys", "list", "--limit=500", "--page-token=abc")
	commands := []string{
		"keys request-add --subject=alice --role=viewer --auth-scheme=hkdf-hmac-sha256",
		"keys approve-add " + id, "keys revoke key",
		"breaker request-override NO/file/default/ipv4/aggregate --candidate-sha256=" + digest,
		"breaker approve-override " + id,
	}
	for _, cmd := range commands {
		invoke(t, 0, strings.Fields(cmd+" --reason=test")...)
		for reason, code := range map[string]int{"deny": 3, "reuse": 4, "fail": 1, "timeout": 5} {
			_, msg := invoke(t, code, strings.Fields(cmd+" --reason="+reason+" -ojson")...)
			if (code == 1 || code == 5) && !strings.Contains(msg, "(Idempotency-Key: ") ||
				code == 3 && !strings.Contains(msg, "SOD_SAME_PRINCIPAL") ||
				code == 4 && !strings.Contains(msg, "IDEMPOTENCY_KEY_REUSED") {
				t.Fatal(msg)
			}
		}
	}
	for _, cmd := range []string{
		"watch",
		"keys list --limit=501",
		"keys list --limit=0",
		"audit --limit=1001",
		"audit --since=bad",
		"audit --until=bad",
		"audit --since=2026-12-28T00:00:00Z --until=2026-12-01T00:00:00Z",
		"audit --actor=BAD",
		"audit --action=test",
		"audit --page-token=?",
		"keys approve-add bad --reason=x",
		"keys revoke bad/id --reason=x",
		"breaker approve-override bad --reason=x",
		"breaker request-override bad --candidate-sha256=" + digest + " --reason=x",
		"breaker request-override NO/file/default/ipv4/aggregate --candidate-sha256=bad --reason=x",
		"keys revoke key --reason=",
		"keys request-add --subject=alice --role=viewer --reason=test",
		"keys request-add --subject=alice --role=approver --auth-scheme=hkdf-hmac-sha256 --reason=test",
		"keys request-add --subject=alice --role=key-admin --auth-scheme=hkdf-hmac-sha256 --reason=test",
		"keys request-add --subject=local-host-admin --role=viewer --auth-scheme=hkdf-hmac-sha256 --reason=test",
	} {
		invoke(t, 2, strings.Fields(cmd)...)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	public, err := ssh.NewPublicKey(pub)
	check(t, err)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public))) + " "
	line += strings.Repeat("x", 4096-len(line))
	path := file(t, dir, "public", line)
	args := []string{"keys", "request-add", "--subject=alice", "--role=viewer", "--reason=test", "--public-key-file", path}
	invoke(t, 0, args...)
	invoke(t, 2, append([]string{"keys", "request-add", "--auth-scheme=hkdf-hmac-sha256"}, args[2:]...)...)
	check(t, os.Symlink(path, path+".link"))
	args[len(args)-1] = path + ".link"
	invoke(t, 2, args...)
	args[len(args)-1] = path
	for _, bad := range []string{line + "x", line[:4095] + "\n", line[:4094] + "\u0085", line[:4095] + "\xff", "ssh-rsa AAAA"} {
		file(t, dir, "public", bad)
		invoke(t, 2, args...)
	}
}

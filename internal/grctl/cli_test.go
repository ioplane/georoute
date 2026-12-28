package grctl

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/ioplane/georoute/internal/controlplane/client"
	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/extras"
	"github.com/ioplane/georoute/internal/manifest"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func setup(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	for _, k := range append(keys(), "config", "context") {
		t.Setenv("GRCTL_"+strings.ToUpper(k), "")
	}
	t.Setenv("SSH_AUTH_SOCK", "")
	t.Setenv("TRACEPARENT", "")
	return dir
}

func invoke(t *testing.T, want int, args ...string) (string, string) {
	t.Helper()
	var out, stderr bytes.Buffer
	code := Run(t.Context(), args, "test", "revision", strings.NewReader(""), &out, &stderr)
	if code != want {
		t.Fatalf("%v: code %d want %d, stderr=%s stdout=%.160s", args, code, want, &stderr, &out)
	}
	return out.String(), stderr.String()
}

func file(t *testing.T, dir, name, data string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	check(t, os.WriteFile(path, []byte(data), 0o600))
	return path
}

func TestCommands(t *testing.T) {
	defer goleak.VerifyNone(t)
	dir := setup(t)
	for _, arg := range []string{"--help", "auth --help", "version", "version -o yaml", "completion zsh", "completion fish", "completion bash --output ignored"} {
		out, _ := invoke(t, 0, strings.Fields(arg)...) // fail-silent-ok: only stdout is under test
		if out == "" {
			t.Fatal(arg)
		}
	}
	for _, arg := range []string{
		"version extra",
		"version --unknown",
		"bad",
		"context bad",
		"auth bad",
		"completion powershell",
		"--config missing version",
		"version --context bad",
		"health",
		"run",
		"diff",
		"manifest verify",
		"auth status --auth bad",
		"version --timeout 0s",
		"version -o bad",
	} {
		invoke(t, 2, strings.Fields(arg)...)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if Run(ctx, []string{"version"}, "", "", nil, io.Discard, io.Discard) != 5 {
		t.Fatal("cancel")
	}
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", dir)
	invoke(t, 0, "version")
}

func TestContexts(t *testing.T) {
	dir := setup(t)
	invoke(t, 0, "context", "set", "lab", "--country=NO", "--principal=alice", "--key-id=op", "--endpoint=https://192.0.2.1")
	invoke(t, 0, "context", "set", "lab", "--audience=test")
	invoke(t, 0, "context", "use", "lab")
	out, _ := invoke(t, 0, "context", "show", "-o", "yaml") // fail-silent-ok: only stdout is under test
	if !strings.Contains(out, `country: "NO"`) || !strings.Contains(out, `principal: "alice"`) {
		t.Fatal(out)
	}
	out, _ = invoke(t, 0, "context", "list") // fail-silent-ok: only stdout is under test
	if !strings.Contains(out, "lab") {
		t.Fatal(out)
	}
	info, err := os.Stat(filepath.Join(dir, "grctl", "config.toml"))
	check(t, err)
	if info.Mode() != 0o600 {
		t.Fatal(info.Mode())
	}
	_, msg := invoke(t, 4, "context", "delete", "lab", "-o", "yaml")
	if !strings.Contains(msg, `"code":4`) {
		t.Fatal(msg)
	}
	invoke(t, 0, "context", "set", "other", "--country=UZ", "--principal=bob")
	t.Setenv("GRCTL_CONTEXT", "other")
	selected, stderr := invoke(t, 0, "auth", "status", "-ojson")
	if stderr != "" || !strings.Contains(selected, `"principal":"bob"`) {
		t.Fatal(selected, stderr)
	}
	selected, stderr = invoke(t, 0, "auth", "status", "--context=lab", "-ojson")
	if stderr != "" || !strings.Contains(selected, `"principal":"alice"`) {
		t.Fatal(selected, stderr)
	}
	t.Setenv("GRCTL_CONTEXT", "")
	invoke(t, 0, "context", "delete", "other")
	invoke(t, 4, "context", "show", "other")
	invoke(t, 2, "context", "use", "BAD")
	invoke(t, 2, "context", "set", "example", "--ca-file=relative")
}

func TestConfig(t *testing.T) {
	dir := setup(t)
	const header = "version=1\n"
	for _, bad := range []string{
		"version=2",
		"other=1",
		"active_context='absent'",
		`active_context = ""`,
		"[defaults]\nauth='operator'",
		"[defaults]\ncountry=NO",
		"[defaults]\ncountry=false",
		"[defaults]\ncountry='no'",
		"[defaults]\ncountry='NO'\ncountry='UZ'",
		"[contexts.lab]\nca_file='~/file'",
		"[contexts.lab]\nunknown='x'",
		"[contexts.lab]\nauth='automation'",
		"[contexts.BAD]\nprincipal='bad'",
	} {
		p := file(t, dir, "config", header+bad)
		_, msg := invoke(t, 2, "--config", p, "-o", "json", "version")
		var v map[string]any
		check(t, json.Unmarshal([]byte(msg), &v))
		if v["code"] != float64(2) {
			t.Fatal(v)
		}
	}
	p := file(t, dir, "config", header+"active_context='lab'\n[defaults]\ncountry='NO'\noutput='json'\n[contexts.lab]\nprincipal='file'\n[contexts.alt]\nprincipal='other'")
	t.Setenv("GRCTL_CONFIG", p)
	for _, want := range []string{"file", "other", "env", "flag"} {
		args := []string{"auth", "status"}
		switch want {
		case "other":
			t.Setenv("GRCTL_CONTEXT", "alt")
		case "env":
			t.Setenv("GRCTL_PRINCIPAL", "env")
		case "flag":
			args = append(args, "--principal=flag")
		}
		out, _ := invoke(t, 0, args...) // fail-silent-ok: only stdout is under test
		if !strings.Contains(out, `"principal":"`+want+`"`) {
			t.Fatal(out)
		}
	}
	t.Setenv("GRCTL_PRINCIPAL", "BAD")
	invoke(t, 2, "auth", "status")
	invoke(t, 0, "auth", "status", "--principal=ok")
	check(t, os.Chmod(p, 0o644))
	invoke(t, 2, "version")
	check(t, os.Symlink(p, p+".link"))
	invoke(t, 2, "--config", p+".link", "version")
}

func TestLimits(t *testing.T) {
	dir := setup(t)
	for _, limit := range []int64{fileLimit, caLimit, keyLimit, manifestLimit, feedLimit, profileLimit, extras.MaxFileBytes} {
		path := file(t, dir, "bounded", "")
		check(t, os.Truncate(path, limit))
		data, err := read(path, limit, true)
		check(t, err)
		if int64(len(data)) != limit {
			t.Fatal(limit)
		}
		check(t, os.Truncate(path, limit+1))
		_, err = read(path, limit, true)
		if report(io.Discard, tableMode, err) != 2 {
			t.Fatal(limit)
		}
	}
	if os.Geteuid() == 0 {
		p := file(t, dir, "foreign", "version=1")
		check(t, os.Chown(p, 1234, -1))
		invoke(t, 2, "version", "--config", p)
	}
}

func TestDiff(t *testing.T) {
	dir := setup(t)
	prev := file(t, dir, "prev", "192.0.2.0/24\n")
	next := file(t, dir, "next", "192.0.2.0/25\n")
	args := []string{"diff", "--prev", prev, "--next", next, "-o", "json"}
	a, err := extras.ReadCanonicalCIDRs(prev)
	check(t, err)
	b, err := extras.ReadCanonicalCIDRs(next)
	check(t, err)
	d, err := cover.Diff(a, b)
	check(t, err)
	want, err := d.CanonicalJSON()
	check(t, err)
	out, _ := invoke(t, 4, append(args, "--max-drop-ratio=1/4")...) // fail-silent-ok: only stdout is under test
	if out != string(want)+"\n" {
		t.Fatal(out)
	}
	invoke(t, 0, append(args, "--max-drop-ratio=1/2")...)
	for _, bad := range []string{"", "1/0", "2/1", "0.1"} {
		invoke(t, 2, append(args, "--max-drop-ratio="+bad)...)
	}
	invoke(t, 2, "diff", "--prev", prev)
}

func TestManifest(t *testing.T) {
	dir := setup(t)
	raw := strings.Repeat("ab", 32)
	t.Setenv("GEOROUTE_MANIFEST_KEY_HEX", "invalid")
	key, err := manifest.ParseKey([]byte(raw))
	check(t, err)
	defer key.Zero()
	for name, d := range map[string]manifest.Domain{"gobgp-v1": manifest.DomainGoBGPV1, "gobgp-v2-json": manifest.DomainGoBGPV2JSON, "gobgp-v2-ndjson": manifest.DomainGoBGPV2NDJSON, "ocserv-v1": manifest.DomainOcservV1} {
		body := "{}"
		switch d {
		case manifest.DomainGoBGPV2NDJSON:
			body = `{"record":"header"}
{"record":"policy"}
{"record":"trailer"}
`
		case manifest.DomainOcservV1:
			body = "# georoute target=ocserv schema=1 country=UZ group=uz-split expansion=0\nroute = 192.0.2.0/25\n"
		case manifest.DomainGoBGPV1, manifest.DomainGoBGPV2JSON:
		}
		sig, e := key.SignForDomain(d, []byte(body))
		check(t, e)
		args := []string{"manifest", "verify", "--domain", name, "--key-file", file(t, dir, "key", raw+"\n"), "--manifest", file(t, dir, "sig", string(sig)), "--artifact", file(t, dir, "body", body)}
		_, msg := invoke(t, 0, args...)
		if strings.Contains(msg, "not verified") != (name != "gobgp-v1") {
			t.Fatal(msg)
		}
		file(t, dir, "sig", "bad")
		invoke(t, 1, args...)
		file(t, dir, "sig", strings.Repeat("x", manifestLimit+1))
		invoke(t, 2, args...)
		file(t, dir, "key", "bad")
		invoke(t, 2, args...)
	}
}

func TestOutput(t *testing.T) {
	const evil = "\x00\x1b\x7f\u0085\u202e\u2069\u200e\u200f\u061c"
	if escape(evil, false) != `\x00\x1B\x7F\x85\u202E\u2069\u200E\u200F\u061C` {
		t.Fatal("controls")
	}
	for mode, want := range map[string]string{"json": "{\"country\":\"NO\"}\n", "yaml": "country: \"NO\"\n", "table": "COUNTRY  NO\n"} {
		var buf bytes.Buffer
		check(t, render(&buf, mode, map[string]string{"country": "NO"}))
		if buf.String() != want {
			t.Fatal(buf.String())
		}
		buf.Reset()
		check(t, render(&buf, mode, map[string]any{"items": []any{map[string]any{"prefix": evil, "family": "ipv4", "policy": "201"}}, "n": 2, "ok": false, "next": nil}))
		if strings.ContainsAny(buf.String(), evil) {
			t.Fatal(buf.String())
		}
	}
}

func TestRemote(t *testing.T) {
	defer goleak.VerifyNone(t)
	dir := setup(t)
	const id = "0b0f1c52-6a53-4f3f-8f0e-2d1c3b4a5968"
	const slow = "0b0f1c52-6a53-4f3f-8f0e-2d1c3b4a5969"
	srv := remoteServer(t, dir, func(w http.ResponseWriter, r *http.Request) {
		body := `{"items":[]}`
		switch r.URL.Path {
		case "/v1/health":
			body = `{"live":true,"ready":false,"checked_at":"2026-12-28T12:00:00Z"}`
		case "/v1/auth/whoami":
			body = `{"principal":"alice","roles":["viewer"],"key_id":"key","auth_scheme":"hkdf-hmac-sha256","audience":"test"}`
		case "/v1/prefixes":
			body = `{"items":[{"prefix":"192.0.2.0/24","family":"ipv4","policy":"201"}],"next_cursor":"","run_id":"` + id + `"}`
		case "/v1/breaker/baselines/NO/file/default/ipv4/aggregate":
			body = `{"key":{"country":"NO","target":"file","instance":"default","family":"ipv4","policy":"aggregate"},"thresholds":{"max_drop_ratio":"1/2","max_baseline_age_seconds":0}}`
		case "/v1/targets/file":
			body = `{"country":"NO","target":"file","instance":"default","mode":"render"}`
		case "/v1/targets":
			body = `{"items":[{"country":"NO","target":"file","instance":"default","mode":"render"}]}`
		case "/v1/status":
			body = `{"items":[{"country":"NO","ready":false,"ipv4_prefixes":0,"ipv6_prefixes":0,"targets":[]}]}`
		case "/v1/runs":
			if r.Header.Get("Idempotency-Key") == slow {
				body = `{"country":"NO","target":"file","dry_run":false,"accepted_at":"2026-12-28T12:00:00Z","state":"accepted","run_id":"` + slow + `"}`
				break
			}
			if r.Header.Get("Idempotency-Key") == id {
				w.WriteHeader(http.StatusGatewayTimeout)
				return
			}
			body = `{"country":"NO","target":"file","dry_run":false,"accepted_at":"2026-12-28T12:00:00Z","state":"accepted","run_id":"` + id + `"}`
		case "/v1/runs/" + slow:
			body = `{"country":"NO","target":"file","dry_run":false,"accepted_at":"2026-12-28T12:00:00Z","state":"running","run_id":"` + slow + `"}`
		case "/v1/runs/" + id:
			body = `{"country":"NO","target":"file","dry_run":false,"accepted_at":"2026-12-28T12:00:00Z","state":"blocked","failure_reason":"BREAKER_BLOCKED","run_id":"` + id + `"}`
		}
		if _, err := fmt.Fprint(w, body); err != nil {
			t.Error(err)
		}
	})
	defer srv.Close()
	t.Setenv("GRCTL_AUTH", "automation")
	t.Setenv("GRCTL_HMAC_KEY_FILE", file(t, dir, "key", strings.Repeat("01", 32)))
	for _, cmd := range []string{
		"auth status",
		"auth test",
		"auth whoami",
		"health",
		"status",
		"run --target file --reason test --dry-run",
		"prefixes --limit 2 --family ipv4 --policy 201 --page-token abc",
		"breaker list",
		"breaker show NO/file/default/ipv4/aggregate",
		"targets list",
		"targets show file",
	} {
		invoke(t, 0, strings.Fields(cmd)...)
	}
	invoke(t, 4, "run", "--target=file", "--reason=test", "--wait")
	_, msg := invoke(t, 5, "run", "--target=file", "--reason=test", "--idempotency-key", id)
	if !strings.Contains(msg, id) {
		t.Fatal(msg)
	}
	_, msg = invoke(t, 5, "run", "--target=file", "--reason=test", "--wait", "--timeout=1s", "-o", "json", "--idempotency-key", slow)
	if !strings.Contains(msg, slow) || !strings.Contains(msg, `"code":5`) {
		t.Fatal(msg)
	}
	for _, cmd := range []string{
		"run",
		"run --target file --reason test --idempotency-key bad",
		"breaker list --target bad",
		"status --country OT",
		"status --country ZZ",
		"prefixes --limit 1001",
		"prefixes --family bad",
		"prefixes --policy bad",
		"prefixes --page-token ?",
		"targets show invalid",
		"breaker show bad",
	} {
		invoke(t, 2, strings.Fields(cmd)...)
	}
	file(t, dir, "key", strings.Repeat("g", 64))
	invoke(t, 2, "health")
	file(t, dir, "key", "bad")
	invoke(t, 2, "health")
	t.Setenv("GRCTL_HMAC_KEY_FILE", "")
	t.Setenv("GRCTL_AUTH", "operator")
	invoke(t, 3, "health")
}

func TestConnectionChecks(t *testing.T) {
	dir := setup(t)
	p := file(t, dir, "bad", "bad")
	for _, args := range [][]string{
		{"--endpoint="},
		{"--auth=operator", "--hmac-key-file", p},
		{"--client-key-file", p},
		{"--identity-fingerprint=invalid"},
		{"--principal="},
		{"--audience=\n"},
		{"--timeout=2h"},
	} {
		invoke(t, 2, append([]string{"auth", "status"}, args...)...)
	}
	invoke(t, 0, "auth", "status", "--identity-fingerprint=SHA256:"+strings.Repeat("A", 43))
	t.Setenv("GRCTL_PRINCIPAL", "alice")
	t.Setenv("GRCTL_KEY_ID", "key")
	t.Setenv("GRCTL_AUDIENCE", "test")
	t.Setenv("GRCTL_ENDPOINT", "https://127.0.0.1")
	invoke(t, 2, "health")
	t.Setenv("GRCTL_CA_FILE", p)
	invoke(t, 2, "health", "--client-cert-file=missing", "--client-key-file", p)
	invoke(t, 2, "health", "--client-cert-file", p, "--client-key-file=missing")
	invoke(t, 2, "health", "--client-cert-file", p, "--client-key-file", p)
	invoke(t, 3, "health", "--auth=automation", "--hmac-key-file=missing")
	check(t, os.Chmod(p, 0o644))
	invoke(t, 2, "health", "--auth=automation", "--hmac-key-file", p)
	cli := commandLine{input: strings.NewReader("")}
	if _, err := cli.password(t.Context()); client.Classify(err).Code != 3 {
		t.Fatal(err)
	}
}

func TestRunStates(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		state string
		code  int
	}{{"succeeded", 0}, {"failed", 1}, {"unknown", 1}, {"running", 5}, {"blocked", 4}} {
		_, err := wait(ctx, nil, client.Result{"run_id": "id", "state": tc.state})
		if client.Classify(err).Code != tc.code {
			t.Fatal(tc, err)
		}
	}
	if _, err := wait(ctx, nil, nil); err == nil {
		t.Fatal("missing run")
	}
}

func TestContextSetIsolation(t *testing.T) {
	dir := setup(t)
	invoke(t, 0, "context", "set", "bot", "--auth=automation", "--hmac-key-file", filepath.Join(dir, "key"))
	invoke(t, 0, "context", "use", "bot")
	t.Setenv("GRCTL_COUNTRY", "UZ")
	invoke(t, 0, "context", "set", "op2", "--endpoint=https://192.0.2.1", "--audience=test", "--ca-file", filepath.Join(dir, "ca"), "--auth=operator", "--principal=alice", "--key-id=op-1", "--identity-fingerprint=SHA256:"+strings.Repeat("A", 43))
	out, _ := invoke(t, 0, "context", "show", "op2", "-o", "json") // fail-silent-ok: only stdout is under test
	if strings.Contains(out, hmacFile) || strings.Contains(out, country) || !strings.Contains(out, `"principal":"alice"`) {
		t.Fatal(out)
	}
	out, _ = invoke(t, 0, "context", "show", "-o", "json") // fail-silent-ok: only stdout is under test
	if !strings.Contains(out, hmacFile) {
		t.Fatal(out)
	}
}

func TestOptionalColumn(t *testing.T) {
	var buf bytes.Buffer
	check(t, rows(&buf, []any{map[string]any{"target": "file"}, map[string]any{"target": "frr", "last_commit_at": "2026-12-28T12:00:00Z"}}))
	if buf.String() != "LAST_COMMIT_AT\tTARGET\n\tfile\n2026-12-28T12:00:00Z\tfrr\n" {
		t.Fatal(buf.String())
	}
}

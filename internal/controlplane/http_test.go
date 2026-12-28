package controlplane

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/ioplane/georoute/internal/controlplane/auth"
	"github.com/ioplane/georoute/internal/controlplane/client"
)

const (
	audience        = "exit-lab"
	healthPath      = "/v1/health"
	runsPath        = "/v1/runs"
	keysPath        = "/v1/keys"
	overridesPath   = "/v1/breaker/overrides"
	auditPath       = "/v1/audit"
	approvePath     = "/approve"
	runBody         = `{"country":"US","target":"file","reason":"refresh"}`
	reasonBody      = `{"reason":"review"}`
	traceHeader     = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"
	signatureHeader = "X-Georoute-Signature"
)

type testOps struct {
	Operations

	grant OverrideGrant
	runID string
	calls atomic.Int32
}

func (o *testOps) Health(context.Context) (Health, error) {
	return Health{Live: true, Ready: true, CheckedAt: time.Now()}, nil
}
func (o *testOps) Status(context.Context, string) ([]CountryStatus, error) { return nil, nil }
func (o *testOps) StartRun(_ context.Context, r RunRequest) (Run, error) {
	o.calls.Add(1)
	return Run{RunID: o.runID, Country: r.Country, Target: r.Target, State: "accepted", AcceptedAt: time.Now()}, nil
}
func (o *testOps) Run(context.Context, string) (Run, error) { return Run{RunID: o.runID}, nil }
func (o *testOps) Prefixes(context.Context, PrefixQuery) (PrefixPage, error) {
	return PrefixPage{RunID: o.runID, Items: []Prefix{
		{Prefix: "192.0.2.0/24", Family: "ipv4", Policy: "201"},
		{Prefix: "2001:db8::/32", Family: "ipv6", Policy: "202"},
	}}, nil
}
func (o *testOps) Targets(context.Context) ([]Target, error)          { return nil, nil }
func (o *testOps) Target(context.Context, TargetKind) (Target, error) { return Target{}, nil }
func (o *testOps) BreakerBaselines(context.Context, BreakerFilter) ([]BreakerBaseline, error) {
	return nil, nil
}

func (o *testOps) BreakerBaseline(_ context.Context, k BreakerKey) (BreakerBaseline, error) {
	return BreakerBaseline{Key: k, LastDecision: &BreakerDecision{
		Reason: "drop_ratio_exceeded", CandidateSHA256: strings.Repeat("a", 64),
	}}, nil
}

func (o *testOps) GrantOverride(_ context.Context, g OverrideGrant) error { o.grant = g; return nil }

type signer struct {
	secret *auth.SecretKey
	key    auth.KeyRecord
	priv   ed25519.PrivateKey
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func identity(t *testing.T, id string, role auth.Role) signer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	key, err := ssh.NewPublicKey(pub)
	check(t, err)
	return signer{priv: priv, key: auth.KeyRecord{
		Principal: id, KeyID: id, Role: role, AuthScheme: auth.AuthSchemeEd25519,
		PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
	}}
}

func (a signer) sign(t *testing.T, r *http.Request, body, idem string) {
	t.Helper()
	k := a.key
	nonce := strings.ReplaceAll(uuid.NewString(), "-", "")
	stamp := time.Now().UTC().Format(time.RFC3339)
	r.Header.Set("X-Georoute-Key-Id", k.KeyID)
	r.Header.Set("X-Georoute-Nonce", nonce)
	r.Header.Set("X-Georoute-Timestamp", stamp)
	r.Header.Set("X-Georoute-Auth-Scheme", string(k.AuthScheme))
	if idem != "" {
		r.Header.Set("Idempotency-Key", idem)
	}
	canonical, err := auth.BuildCanonicalRequest(auth.CanonicalRequest{
		Audience: audience, AuthScheme: k.AuthScheme, BodySHA256: auth.BodyDigestHex([]byte(body)), Nonce: nonce,
		KeyID: k.KeyID, Timestamp: stamp, Operation: r.Method + " " + r.URL.RequestURI(),
		Principal: k.Principal, IdempotencyKey: idem,
	})
	check(t, err)
	var sig []byte
	if a.secret == nil {
		sig = auth.SignEd25519(a.priv, canonical)
	} else {
		salt := uuid.New()
		r.Header.Set("X-Georoute-Salt", hex.EncodeToString(salt[:]))
		sig, err = auth.SignHKDFHMAC(a.secret, salt[:], canonical)
		check(t, err)
	}
	r.Header.Set(signatureHeader, hex.EncodeToString(sig))
}

type fixture struct {
	ca       []byte
	client   *http.Client
	store    *auth.Store
	ops      *testOps
	svc      *Service
	url      string
	dir      string
	admins   []signer
	failures atomic.Int32
	traces   atomic.Int32
}

func (f *fixture) enroll(t *testing.T, name string, role auth.Role, hmac bool) signer {
	t.Helper()
	a := identity(t, name, role)
	if hmac {
		a.key.AuthScheme = auth.AuthSchemeHKDFHMACSHA256
		a.key.PublicKey = ""
	}
	k, err := f.store.RequestKey("alice", auth.KeyRequest{
		Subject: name, Role: role,
		AuthScheme: a.key.AuthScheme, PublicKey: a.key.PublicKey,
	})
	check(t, err)
	if hmac {
		raw := []byte(auth.BodyDigestHex([]byte(uuid.NewString())))
		check(t, os.WriteFile(filepath.Join(f.dir, k.RequestID+".key"), raw, 0o600))
		a.secret, err = auth.ParseSecretKeyHex(raw)
		check(t, err)
		t.Cleanup(a.secret.Zero)
	}
	a.key, err = f.store.ApproveKey(k.RequestID, "bob")
	check(t, err)
	return a
}

func setup(t *testing.T, mutual bool) *fixture {
	t.Helper()
	t.Cleanup(func() { goleak.VerifyNone(t) })
	f := &fixture{dir: filepath.Join(t.TempDir(), "state"), ops: &testOps{runID: uuid.NewString()}}
	var err error
	f.store, err = auth.OpenStore(f.dir, auth.StoreOptions{SecretsDir: f.dir})
	check(t, err)
	t.Cleanup(func() { check(t, f.store.Close()) })
	var file auth.BootstrapFile
	for _, name := range []string{"alice", "bob"} {
		a := identity(t, name, auth.RoleKeyAdmin)
		f.admins = append(f.admins, a)
		file.Keys = append(file.Keys, auth.BootstrapKeyEntry{
			KeyID: name, Principal: name, Role: a.key.Role,
			AuthScheme: a.key.AuthScheme, PublicKey: a.key.PublicKey,
		})
	}
	b, err := json.Marshal(file)
	check(t, err)
	path := filepath.Join(f.dir, "bootstrap")
	check(t, os.WriteFile(path, b, 0o600))
	_, err = f.store.BootstrapKeys(path)
	check(t, err)
	f.svc, err = NewService(t.Context(), auth.Authenticator{Store: f.store, Audience: audience}, f.ops, f.dir, Hooks{
		Logger: slog.New(slog.DiscardHandler), OnAuthFailure: func(string) { f.failures.Add(1) },
		AttachTrace: func(ctx context.Context, _, _ string, _ bool) context.Context { f.traces.Add(1); return ctx },
	})
	check(t, err)
	f.start(t, mutual)
	return f
}

func (f *fixture) start(t *testing.T, mutual bool) {
	t.Helper()
	cert := testCertificate(t)
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
	var ca []byte
	if mutual {
		ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
		cfg.Certificates = []tls.Certificate{cert}
	}
	srv, err := NewServer("127.0.0.1:0", f.svc, cert, ca)
	check(t, err)
	check(t, srv.PreBind(t.Context()))
	done := make(chan error, 1)
	go func() { done <- srv.Start() }()
	f.ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	f.url = "https://" + srv.Addr()
	f.client = &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: readTimeout}
	t.Cleanup(func() {
		f.client.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), readTimeout)
		defer cancel()
		check(t, srv.Shutdown(ctx))
		check(t, <-done)
	})
}

func (f *fixture) request(t *testing.T, a signer, path, body, idem string) *http.Request {
	t.Helper()
	method := http.MethodGet
	if body != "" {
		method = http.MethodPost
		if idem == "" {
			idem = uuid.NewString()
		}
	}
	r, err := http.NewRequestWithContext(t.Context(), method, f.url+path, strings.NewReader(body))
	check(t, err)
	r.Header.Set("Content-Type", jsonType)
	r.Header.Set("Traceparent", traceHeader)
	a.sign(t, r, body, idem)
	return r
}

func (f *fixture) send(t *testing.T, r *http.Request, status int) []byte {
	t.Helper()
	res, err := f.client.Do(r)
	check(t, err)
	data, err := io.ReadAll(res.Body)
	check(t, err)
	check(t, res.Body.Close())
	if res.TLS.Version != tls.VersionTLS13 || res.StatusCode != status {
		t.Fatalf("%s: %d %s", r.URL.Path, res.StatusCode, data)
	}
	if status == http.StatusAccepted {
		checkLocation(t, r.URL.Path, res.Header.Get("Location"), data)
	}
	if status >= http.StatusBadRequest {
		var p auth.ProblemDetails
		check(t, json.Unmarshal(data, &p))
		if res.Header.Get("Content-Type") != problemType || p.Status != status || p.Reason == "" ||
			p.Instance != "urn:uuid:"+p.RequestID {
			t.Fatal(string(data))
		}
	}
	return data
}

func checkLocation(t *testing.T, path, got string, data []byte) {
	t.Helper()
	var resp struct {
		RunID     string `json:"run_id"`
		RequestID string `json:"request_id"`
	}
	check(t, json.Unmarshal(data, &resp))
	id := resp.RequestID
	switch path {
	case runsPath:
		id = resp.RunID
	case keysPath:
		path = "/v1/key-requests"
	case overridesPath:
	default:
		t.Fatal(path)
	}
	if id == "" || got != path+"/"+id {
		t.Fatalf("Location %q, expected %s/%s", got, path, id)
	}
}

func (f *fixture) accepted(t *testing.T, a signer, path, body string) []byte {
	t.Helper()
	idem := uuid.NewString()
	send := func() []byte { return f.send(t, f.request(t, a, path, body, idem), http.StatusAccepted) }
	first := send()
	if !bytes.Equal(first, send()) {
		t.Fatal("replay changed response")
	}
	return first
}

func (f *fixture) call(t *testing.T, a signer, path, body string, status int) []byte {
	t.Helper()
	return f.send(t, f.request(t, a, path, body, ""), status)
}

func TestHTTPS(t *testing.T) {
	f := setup(t, false)
	op := f.enroll(t, "operator", auth.RoleOperator, false)
	viewer := f.enroll(t, "viewer", auth.RoleViewer, true)
	audit := f.enroll(t, "audit", auth.RoleAuditor, true)
	for _, a := range []signer{viewer, op} {
		for _, path := range []string{
			healthPath, "/v1/status?country=US", "/v1/auth/whoami", "/v1/targets", "/v1/targets/file",
			"/v1/prefixes?limit=2&country=US&family=ipv4&policy=201", "/v1/breaker/baselines?target=file",
			"/v1/breaker/baselines/US/file/default/ipv4/aggregate",
		} {
			f.call(t, a, path, "", http.StatusOK)
		}
	}
	f.call(t, audit, auditPath+"?limit=1&actor=alice&action=run", "", http.StatusOK)
	f.call(t, viewer, runsPath, runBody, http.StatusForbidden)
	idem := uuid.NewString()
	a := f.send(t, f.request(t, op, runsPath, runBody, idem), http.StatusAccepted)
	b := f.send(t, f.request(t, op, runsPath, runBody, idem), http.StatusAccepted)
	if !bytes.Equal(a, b) || f.ops.calls.Load() != 1 {
		t.Fatal("duplicate execution")
	}
	f.send(t, f.request(t, op, runsPath, runBody+" ", idem), http.StatusConflict)
	f.call(t, op, runsPath+"/"+f.ops.runID, "", http.StatusOK)
	if f.traces.Load() == 0 {
		t.Fatal("missing trace")
	}
}

func TestKeyLifecycle(t *testing.T) {
	f := setup(t, false)
	a, b := f.admins[0], f.admins[1]
	f.call(t, a, keysPath+"?limit=1", "", http.StatusOK)
	pub := identity(t, "reader", auth.RoleViewer)
	body := `{"subject":"reader","role":"viewer","public_key":"` + pub.key.PublicKey + `","reason":"rotate"}`
	var k auth.KeyRecord
	check(t, json.Unmarshal(f.accepted(t, a, keysPath, body), &k))
	path := "/v1/key-requests/" + k.RequestID
	f.call(t, b, path, "", http.StatusOK)
	other := f.enroll(t, "alice", auth.RoleKeyAdmin, false)
	f.call(t, other, path+approvePath, reasonBody, http.StatusForbidden)
	idem := uuid.NewString()
	approve := func() []byte { return f.send(t, f.request(t, b, path+approvePath, reasonBody, idem), http.StatusOK) }
	first := approve()
	if !bytes.Equal(first, approve()) {
		t.Fatal("approval replay")
	}
	check(t, json.Unmarshal(first, &k))
	f.call(t, b, keysPath+"/"+k.KeyID+"/revoke", reasonBody, http.StatusOK)
}

func adminClient(t *testing.T, addr string, ca []byte, a signer) *client.Client {
	t.Helper()
	pub, err := ssh.NewPublicKey(a.priv.Public())
	check(t, err)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(a.priv, "", []byte("test"))
	check(t, err)
	id := client.Identity{
		Audience: audience, Principal: a.key.Principal, KeyID: a.key.KeyID, Fingerprint: ssh.FingerprintSHA256(pub),
		ReadIdentity: func() ([]byte, error) { return pem.EncodeToMemory(block), nil },
		Prompt:       func(context.Context) ([]byte, error) { return []byte("test"), nil },
	}
	c, err := client.New(t.Context(), addr, "", id, ca, nil, nil)
	check(t, err)
	t.Cleanup(func() { check(t, c.Close()) })
	return c
}

func TestClientKeyLifecycle(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	for _, transport := range []string{"https", "unix"} {
		t.Run(transport, func(t *testing.T) {
			f := setup(t, false)
			addr, ca := f.url, f.ca
			if transport == "unix" {
				addr, ca = f.rpc(t, true, false).conn.Target(), nil
			}
			a, b := adminClient(t, addr, ca, f.admins[0]), adminClient(t, addr, ca, f.admins[1])
			ctx := t.Context()
			req := client.KeyRequest{Subject: "reader", Role: "viewer", PublicKey: identity(t, "reader", auth.RoleViewer).key.PublicKey, Reason: "rotate"}
			pendingKey, err := a.KeysRequestAdd(ctx, req, uuid.NewString())
			check(t, err)
			request, ok := pendingKey["request_id"].(string)
			if !ok || pendingKey["state"] != "pending" || pendingKey["expires_at"] == nil {
				t.Fatal(pendingKey)
			}
			active, err := b.KeysApproveAdd(ctx, request, "approve", uuid.NewString())
			check(t, err)
			id, ok := active["key_id"].(string)
			if !ok {
				t.Fatal(active)
			}
			verify := func(key client.Result, state string) {
				t.Helper()
				if _, exists := key["expires_at"]; exists || key["state"] != state || key["key_id"] != id {
					t.Fatal(key)
				}
				page, listErr := a.KeysList(ctx, client.KeysQuery{})
				check(t, listErr)
				items, ok := page["items"].([]any)
				if !ok {
					t.Fatal(page)
				}
				for _, v := range items {
					item, ok := v.(map[string]any)
					if ok && item["key_id"] == id {
						if _, exists := item["expires_at"]; exists || item["state"] != state {
							t.Fatal(item)
						}
						return
					}
				}
				t.Fatal("missing key", id)
			}
			verify(active, "active")
			revoked, err := a.KeysRevoke(ctx, id, "revoke", uuid.NewString())
			check(t, err)
			verify(revoked, "revoked")
		})
	}
}

func TestOverrideLifecycle(t *testing.T) {
	f := setup(t, false)
	actor := f.enroll(t, "operator", auth.RoleOperator, true)
	approver := f.enroll(t, "reviewer", auth.RoleApprover, false)
	key := BreakerKey{Country: "US", Target: "file", Instance: "default", Family: "ipv4", Policy: "aggregate"}
	body, err := json.Marshal(OverrideRequest{Key: key, Reason: "review", CandidateSHA256: strings.Repeat("a", 64)})
	check(t, err)
	for _, suffix := range []string{approvePath, "/reject"} {
		var o BreakerOverride
		check(t, json.Unmarshal(f.accepted(t, actor, overridesPath, string(body)), &o))
		path := overridesPath + "/" + o.RequestID
		f.call(t, actor, path, "", http.StatusOK)
		f.call(t, actor, path+suffix, reasonBody, http.StatusForbidden)
		idem := uuid.NewString()
		for range 2 {
			f.send(t, f.request(t, approver, path+suffix, reasonBody, idem), http.StatusOK)
		}
		f.call(t, approver, path+suffix, reasonBody, http.StatusPreconditionFailed)
	}
	f.call(t, actor, "/v1/breaker/requests?country=US&limit=1", "", http.StatusOK)
	check(t, f.ops.grant.Consume())
	if f.ops.grant.Consume() == nil {
		t.Fatal("grant reused")
	}
}

func testCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	check(t, err)
	leaf, err := x509.ParseCertificate(der)
	check(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
}

func TestLastPageFields(t *testing.T) {
	f := setup(t, false)
	op := f.enroll(t, "operator", auth.RoleOperator, false)
	auditor := f.enroll(t, "audit", auth.RoleAuditor, true)
	page := func(a signer, path string) map[string]any {
		t.Helper()
		var raw map[string]any
		check(t, json.Unmarshal(f.call(t, a, path, "", http.StatusOK), &raw))
		if v, ok := raw["next_cursor"]; !ok || v != "" {
			t.Fatal(path, raw)
		}
		return raw
	}
	page(op, "/v1/prefixes?country=US")
	page(op, "/v1/breaker/requests")
	page(f.admins[0], keysPath)
	raw := page(auditor, auditPath+"?action=bootstrap.import_keys")
	items, ok := raw["items"].([]any)
	if !ok || len(items) == 0 {
		t.Fatal(raw)
	}
	for _, item := range items {
		record, ok := item.(map[string]any)
		if !ok || record["action"] != "bootstrap.import_keys" || record["key_id"] != "" {
			t.Fatal(item)
		}
	}
}

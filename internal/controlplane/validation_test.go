package controlplane

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ioplane/georoute/internal/controlplane/auth"
)

func TestAuthenticationAndTransport(t *testing.T) {
	f := setup(t, true)
	a := f.admins[0]
	before, err := f.store.ListAuditRecords(auth.AuditQuery{})
	check(t, err)
	r := f.request(t, a, healthPath, "", "")
	f.send(t, r, http.StatusOK)
	if !bytes.Contains(f.send(t, r, http.StatusUnauthorized), []byte(auth.ReasonNonceReused)) {
		t.Fatal("nonce replay")
	}
	for _, change := range []func(http.Header){
		func(h http.Header) { h.Del(signatureHeader) },
		func(h http.Header) { h.Add(signatureHeader, h.Get(signatureHeader)) },
		func(h http.Header) { h.Set(signatureHeader, strings.Repeat("0", 128)) },
	} {
		req := f.request(t, a, healthPath, "", "")
		change(req.Header)
		f.send(t, req, http.StatusUnauthorized)
	}
	bad := f.request(t, a, keysPath, reasonBody, "")
	bad.Body = io.NopCloser(strings.NewReader(strings.ToUpper(reasonBody)))
	f.send(t, bad, http.StatusUnauthorized)
	noAuth := f.request(t, a, "/v1/key-requests/bad/approve", reasonBody, "")
	noAuth.Header = http.Header{"Content-Type": {jsonType}}
	f.send(t, noAuth, http.StatusUnauthorized)
	after, err := f.store.ListAuditRecords(auth.AuditQuery{})
	check(t, err)
	if len(after.Items) != len(before.Items) || f.failures.Load() != 6 {
		t.Fatal("unexpected audit or failure count")
	}
	encoded := f.request(t, a, keysPath, reasonBody, "")
	encoded.Header.Set("Content-Encoding", "identity")
	f.send(t, encoded, http.StatusBadRequest)
	encoded.Header.Del("Content-Encoding")
	encoded.Header.Set("Content-Type", "text/plain")
	encoded.Body = io.NopCloser(strings.NewReader(reasonBody))
	f.send(t, encoded, http.StatusUnsupportedMediaType)
	f.call(t, a, keysPath, strings.Repeat("x", auth.MaxBodyBytes+1), http.StatusRequestEntityTooLarge)
	get := f.request(t, a, healthPath, "", "")
	get.Body = io.NopCloser(strings.NewReader(reasonBody))
	get.ContentLength = int64(len(reasonBody))
	f.send(t, get, http.StatusBadRequest)
	f.call(t, a, "/v1//health", "", http.StatusNotFound)
}

func TestInputs(t *testing.T) {
	f := setup(t, false)
	op := f.enroll(t, "operator", auth.RoleOperator, false)
	for _, tc := range []struct {
		path, body, field string
		code              auth.ViolationCode
	}{
		{healthPath + "?unknown=1", "", "query", auth.ViolationUnknown},
		{"/v1/status?country=US&country=US", "", "country", auth.ViolationDuplicate},
		{runsPath, `{"country":"US","country":"US"}`, "body", auth.ViolationDuplicate},
		{runsPath, `{"force":true}`, "body", auth.ViolationUnknown},
		{runsPath, runBody + "{}", "body", auth.ViolationInvalidFormat},
		{runsPath, strings.Replace(runBody, "refresh", `bad\ntext`, 1), "reason", auth.ViolationInvalidFormat},
		{"/v1/targets/bad", "", "target_id", auth.ViolationInvalidValue},
		{runsPath + "/bad", "", "run_id", auth.ViolationInvalidFormat},
		{overridesPath + "/bad", "", "request_id", auth.ViolationInvalidFormat},
		{runsPath, `{"country":"US","target":"file"}`, "reason", auth.ViolationRequired},
		{runsPath, `{"country":"US","target":"bad"}`, "target", auth.ViolationInvalidValue},
		{runsPath, strings.Replace(runBody, "refresh", strings.Repeat("é", 257), 1), "reason", auth.ViolationTooLong},
		{"/v1/breaker/baselines/US/file/default/bad/201", "", "key.family", auth.ViolationInvalidValue},
		{"/v1/prefixes", "", "country", auth.ViolationRequired},
		{"/v1/status?country=ZZ", "", "country", auth.ViolationInvalidValue},
	} {
		var p auth.ProblemDetails
		check(t, json.Unmarshal(f.call(t, op, tc.path, tc.body, http.StatusBadRequest), &p))
		if len(p.Errors) != 1 || p.Errors[0].Field != tc.field || p.Errors[0].Code != tc.code {
			t.Fatal(p)
		}
	}
}

func TestInvalidFilters(t *testing.T) {
	f := setup(t, false)
	op := f.enroll(t, "operator", auth.RoleOperator, false)
	for _, path := range []string{
		"/v1/status?country=OT",
		"/v1/prefixes?country=US&family=bad", "/v1/prefixes?country=US&policy=bad",
		"/v1/breaker/baselines?target=bad", "/v1/breaker/requests?state=bad", "/v1/breaker/requests?limit=501",
	} {
		f.call(t, op, path, "", http.StatusBadRequest)
	}
}

func TestValidation(t *testing.T) {
	for _, v := range routes() {
		for _, raw := range []string{
			"a=%", "limit=0", "limit=1001", "cursor=!", "since=bad", "actor=BAD", "action=bad",
			"since=2026-01-01T00:00:00Z&until=2025-01-01T00:00:00Z", "country=",
		} {
			if _, err := v.parseQueryParams(raw); err == nil {
				t.Error(v.path, raw)
			}
		}
	}
	for _, bad := range []string{"null", "[]", "{} {}", "{", `{"reason":null}`, `{"reason":"` + "\xff" + `"}`} {
		var req RunRequest
		if strictJSONDecode([]byte(bad), &req) == nil {
			t.Error(bad)
		}
	}
	for _, bad := range []string{
		`{}`, `{"subject":"reader"}`, `{"subject":"reader","role":"viewer"}`,
		`{"subject":"reader","role":"viewer","auth_scheme":"bad"}`,
		`{"subject":"reader","role":"approver","auth_scheme":"hkdf-hmac-sha256"}`,
	} {
		var in Input
		if in.decodeKey([]byte(bad)) == nil {
			t.Error(bad)
		}
	}
	for _, bad := range []string{`{}`, `{"country":"US","target":"bad"}`, `{"country":"us"}`} {
		var in Input
		if in.decodeBody(auth.OpStartRun, []byte(bad)) == nil {
			t.Error(bad)
		}
		if in.decodeBody(auth.OpRequestBreakerOverride, []byte(bad)) == nil {
			t.Error(bad)
		}
	}
}

func TestConcurrentRequests(t *testing.T) {
	f := setup(t, false)
	a := f.enroll(t, "operator", auth.RoleOperator, false)
	idem := uuid.NewString()
	for _, replay := range []bool{false, true} {
		first := f.request(t, a, runsPath, runBody, idem)
		var group sync.WaitGroup
		const workers = 8
		statuses := make(chan int, workers)
		for range workers {
			req := f.request(t, a, runsPath, runBody, idem)
			if replay {
				req.Header = first.Header.Clone()
			}
			group.Go(func() {
				res := httptest.NewRecorder()
				req.RequestURI = req.URL.RequestURI()
				f.svc.ServeHTTP(res, req)
				statuses <- res.Code
			})
		}
		group.Wait()
		close(statuses)
		var accepted, denied int
		for status := range statuses {
			switch status {
			case http.StatusAccepted:
				accepted++
			case http.StatusUnauthorized:
				denied++
			case http.StatusConflict:
			default:
				t.Error(status)
			}
		}
		if accepted == 0 || replay && denied != workers-1 || f.ops.calls.Load() != 1 {
			t.Fatal(accepted, denied)
		}
	}
}

func TestConnectionCap(t *testing.T) {
	var cfg net.ListenConfig
	ln, err := cfg.Listen(t.Context(), "tcp", "127.0.0.1:0")
	check(t, err)
	l := &boundedListener{ln, make(chan struct{}, maxConnections)}
	dial := func() net.Conn {
		var d net.Dialer
		c, e := d.DialContext(t.Context(), "tcp", ln.Addr().String())
		check(t, e)
		t.Cleanup(func() { check(t, c.Close()) })
		return c
	}
	for range maxConnections {
		dial()
		c, e := l.Accept()
		check(t, e)
		t.Cleanup(func() { check(t, c.Close()) })
	}
	excess := dial()
	done := make(chan error, 1)
	go func() { _, e := l.Accept(); done <- e }()

	check(t, excess.SetReadDeadline(time.Now().Add(time.Second)))
	if _, err = excess.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	check(t, ln.Close())
	if !errors.Is(<-done, net.ErrClosed) {
		t.Fatal("accept did not stop")
	}
}

func TestRateAndTrace(t *testing.T) {
	f := setup(t, false)
	a := f.admins[0]
	now := time.Now()
	f.svc.verifier.Clock = func() time.Time { return now }
	for range requestsPerSecond {
		f.call(t, a, healthPath, "", http.StatusOK)
	}
	f.call(t, a, healthPath, "", http.StatusTooManyRequests)
	f.call(t, f.admins[1], healthPath, "", http.StatusOK)
	var buf bytes.Buffer
	hooks := Hooks{Logger: slog.New(slog.NewTextHandler(&buf, nil))}
	ctx, l := hooks.trace(t.Context(), traceHeader)
	l.InfoContext(ctx, "trace")
	if !strings.Contains(buf.String(), "span_id=0123456789abcdef") {
		t.Fatal(buf.String())
	}
	_, plain := hooks.trace(t.Context(), "bad")
	if plain != hooks.Logger {
		t.Fatal("bad trace accepted")
	}
	if failure(context.DeadlineExceeded).HTTPStatus() != http.StatusGatewayTimeout {
		t.Fatal("deadline")
	}
}

func TestDurableOverrides(t *testing.T) {
	f := setup(t, false)
	svc := f.svc
	req := OverrideRequest{
		Key:    BreakerKey{Country: "US", Target: "file", Instance: "default", Family: "ipv4", Policy: "aggregate"},
		Reason: "review", CandidateSHA256: strings.Repeat("a", 64),
	}
	a, err := svc.requestOverride(t.Context(), req, "operator")
	check(t, err)
	_, err = svc.requestOverride(t.Context(), req, "operator")
	check(t, err)
	_, err = svc.decide(t.Context(), a.RequestID, "approver", "approve", true)
	check(t, err)
	restored, err := NewService(t.Context(), svc.verifier, f.ops, f.dir, Hooks{})
	check(t, err)
	o := &restored.overrides
	p, err := o.list(Input{Limit: 1})
	check(t, err)
	if p.NextCursor == "" {
		t.Fatal("missing cursor")
	}
	p, err = o.list(Input{Cursor: p.NextCursor})
	check(t, err)
	if len(p.Items) != 1 || p.NextCursor != "" {
		t.Fatal(p)
	}
	if _, err = o.list(Input{Cursor: "bad"}); err == nil {
		t.Fatal("accepted invalid cursor")
	}
	o.clock = func() time.Time { return a.ExpiresAt.Add(time.Second) }
	_, err = restored.decide(t.Context(), a.RequestID, "bob", "expire", true)
	if failure(err).Reason != auth.ReasonRequestExpired {
		t.Fatal(err)
	}
	if _, err = o.get("missing"); failure(err).Reason != auth.ReasonNotFound {
		t.Fatal(err)
	}
	if err = svc.candidate(t.Context(), req.Key, "wrong"); failure(err).Reason != auth.ReasonCandidateMismatch {
		t.Fatal(err)
	}
	check(t, os.WriteFile(filepath.Join(f.dir, "overrides.json"), []byte("null"), 0o600))
	if _, err = NewService(t.Context(), svc.verifier, f.ops, f.dir, Hooks{}); err == nil {
		t.Fatal("accepted null state")
	}
}

func FuzzStrictJSONDecode(f *testing.F) {
	f.Add([]byte(runBody))
	f.Fuzz(func(t *testing.T, b []byte) {
		var r RunRequest
		if strictJSONDecode(b, &r) == nil && !jsontextValid(b) {
			t.Fatal("invalid JSON accepted")
		}
	})
}

func jsontextValid(b []byte) bool {
	var obj map[string]any
	return json.Unmarshal(b, &obj) == nil && obj != nil
}

func FuzzParseQueryParams(f *testing.F) {
	f.Add("country=US&limit=1")
	f.Fuzz(func(t *testing.T, raw string) {
		v := route{op: auth.OpListPrefixes, query: "country family policy limit cursor"}
		in, err := v.parseQueryParams(raw)
		if err == nil && (!validCountry(in.Country) || in.Limit < 1 || in.Limit > auth.MaxAuditLimit) {
			t.Fatal(in)
		}
	})
}

func TestServerLimits(t *testing.T) {
	f := setup(t, false)
	cert := testCertificate(t)
	srv, err := NewServer("127.0.0.1:0", f.svc, cert, nil)
	check(t, err)
	if srv.Start() == nil {
		t.Fatal("served without binding")
	}
	check(t, srv.PreBind(t.Context()))
	if srv.PreBind(t.Context()) == nil {
		t.Fatal("duplicate bind")
	}
	other, err := NewServer(srv.Addr(), f.svc, cert, nil)
	check(t, err)
	if other.PreBind(t.Context()) == nil {
		t.Fatal("address conflict ignored")
	}
	check(t, srv.Shutdown(t.Context()))
	if _, err = NewServer("", f.svc, cert, []byte("invalid")); err == nil {
		t.Fatal("invalid CA")
	}
	if _, err = NewServer("", nil, cert, nil); err == nil {
		t.Fatal("missing service")
	}
	if _, err = NewService(t.Context(), auth.Authenticator{}, nil, "", Hooks{}); err == nil {
		t.Fatal("missing store")
	}
	if srv.server.MaxHeaderBytes != auth.MaxHeaderBlockBytes || srv.server.ReadTimeout != readTimeout ||
		srv.server.ReadHeaderTimeout != readTimeout {
		t.Fatal("wrong limits")
	}
}

func TestDeadlineResponse(t *testing.T) {
	f := setup(t, false)
	r := f.request(t, f.admins[0], healthPath, "", "")
	r.RequestURI = r.URL.RequestURI()
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	rec := httptest.NewRecorder()
	f.svc.ServeHTTP(rec, r.WithContext(ctx))
	if rec.Code != http.StatusGatewayTimeout || !strings.Contains(rec.Body.String(), string(auth.ReasonDeadlineExceeded)) {
		t.Fatal(rec.Code, rec.Body.String())
	}
}

func TestInvalidKeyID(t *testing.T) {
	f := setup(t, false)
	var p auth.ProblemDetails
	body := f.call(t, f.admins[0], "/v1/keys/BAD!/revoke", reasonBody, http.StatusBadRequest)
	check(t, json.Unmarshal(body, &p))
	if len(p.Errors) != 1 || p.Errors[0].Field != "key_id" || p.Errors[0].Code != auth.ViolationInvalidFormat {
		t.Fatal(p)
	}
}

func TestKeyViolations(t *testing.T) {
	f := setup(t, false)
	const base = `{"subject":"reader","role":"viewer","reason":"rotate"`
	for _, tc := range []struct {
		body, field string
		code        auth.ViolationCode
	}{
		{`{}`, "subject", auth.ViolationRequired},
		{`{"subject":"local-host-admin"}`, "subject", auth.ViolationInvalidValue},
		{base + "}", "public_key", auth.ViolationRequired},
		{base + `,"public_key":"bad"}`, "public_key", auth.ViolationInvalidFormat},
		{base + `,"public_key":"` + strings.Repeat("é", 2049) + `"}`, "public_key", auth.ViolationTooLong},
		{base + `,"auth_scheme":"hkdf-hmac-sha256","public_key":""}`, "public_key", auth.ViolationForbidden},
	} {
		var p auth.ProblemDetails
		check(t, json.Unmarshal(f.call(t, f.admins[0], keysPath, tc.body, http.StatusBadRequest), &p))
		if len(p.Errors) != 1 || p.Errors[0].Field != tc.field || p.Errors[0].Code != tc.code {
			t.Fatal(p)
		}
	}
}

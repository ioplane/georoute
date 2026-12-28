package auth

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/goleak"
)

func signed(t *testing.T, key KeyRecord, priv ed25519.PrivateKey, op Operation, nonce string) AuthRequest {
	t.Helper()
	p, ok := PolicyFor(op)
	if !ok {
		t.Fatal("unknown operation")
	}
	req := AuthRequest{
		Operation: op, SignedOperation: "POST /georoute.v1.ControlPlaneService/" + strings.TrimPrefix(string(op), service),
		WireProtocol: WireProtocolGRPCProtobuf, Headers: readHeaders(),
	}
	h := req.Headers
	h["x-georoute-key-id"] = []string{key.KeyID}
	h["x-georoute-nonce"] = []string{nonce}
	h["x-georoute-auth-scheme"] = []string{string(key.AuthScheme)}
	c := CanonicalRequest{
		Audience: "exit-lab", AuthScheme: key.AuthScheme, KeyID: key.KeyID, Nonce: nonce,
		Timestamp: instant().Format(timeLayout), Operation: req.SignedOperation, Principal: key.Principal, BodySHA256: emptyDigest,
	}
	if p.Mutation() {
		h[idemHeader] = []string{idemID}
		c.IdempotencyKey = idemID
	}
	data, err := BuildCanonicalRequest(c)
	check(t, err)
	var sig []byte
	if priv != nil {
		sig = SignEd25519(priv, data)
	} else {
		h["x-georoute-salt"] = []string{saltHex}
		salt, decodeErr := hex.DecodeString(saltHex)
		check(t, decodeErr)
		secret, parseErr := ParseSecretKeyHex([]byte(masterHex))
		check(t, parseErr)
		defer secret.Zero()
		sig, err = SignHKDFHMAC(secret, salt, data)
		check(t, err)
	}
	h["x-georoute-signature"] = []string{hex.EncodeToString(sig)}

	return req
}

func TestVerifierOrder(t *testing.T) {
	s := openTest(t, t.TempDir(), StoreOptions{})
	priv := bootstrap(t, s)
	key, ok := s.active("key1")
	if !ok {
		t.Fatal("admin missing")
	}
	req := signed(t, key, priv, OpGetStatus, saltHex)
	a := Authenticator{Store: s, Audience: "exit-lab"}
	for _, tc := range []struct {
		change func(*AuthRequest)
		reason ErrorReason
	}{
		{func(r *AuthRequest) { r.Body = make([]byte, MaxBodyBytes+1) }, ReasonPayloadTooLarge},
		{func(r *AuthRequest) { r.WireProtocol = WireProtocolLocal }, ReasonInvalidArgument},
		{func(r *AuthRequest) { r.Operation = "unknown" }, ReasonPermissionDenied},
		{func(r *AuthRequest) { r.SignedOperation += "?a" }, ReasonAuthenticationFailed},
		{func(r *AuthRequest) { r.Body = []byte("bad") }, ReasonAuthenticationFailed},
		{func(r *AuthRequest) { r.Headers["X-Georoute-Nonce"] = []string{saltHex} }, ReasonAuthenticationFailed},
		{func(r *AuthRequest) { r.Headers["x-georoute-key-id"] = []string{"unknown"} }, ReasonAuthenticationFailed},
		{func(r *AuthRequest) { r.Headers["x-georoute-signature"] = []string{strings.Repeat("0", 128)} }, ReasonAuthenticationFailed},
		{func(r *AuthRequest) {
			r.Headers["x-georoute-auth-scheme"] = []string{string(AuthSchemeHKDFHMACSHA256)}
			r.Headers["x-georoute-salt"] = []string{saltHex}
			r.Headers["x-georoute-signature"] = []string{macHex}
		}, ReasonAuthenticationFailed},
	} {
		bad := req
		bad.Headers = maps.Clone(req.Headers)
		tc.change(&bad)
		_, err := a.VerifyAndAuthorize(bad)
		wantReason(t, err, tc.reason)
	}
	for _, delta := range []time.Duration{-61 * time.Second, 61 * time.Second} {
		a.Clock = func() time.Time { return instant().Add(delta) }
		_, err := a.VerifyAndAuthorize(req)
		wantReason(t, err, ReasonAuthenticationFailed)
	}
	a.Clock = nil
	log, err := s.ListAuditRecords(AuditQuery{})
	check(t, err)
	if len(s.state.Nonces) != 0 || len(log.Items) != 1 {
		t.Fatal("anonymous failure consumed storage")
	}
	_, err = a.VerifyAndAuthorize(req)
	check(t, err)
	denied := signed(t, key, priv, OpStartRun, strings.Repeat("1", 32))
	_, err = a.VerifyAndAuthorize(denied)
	wantReason(t, err, ReasonPermissionDenied)
	_, err = a.VerifyAndAuthorize(denied)
	wantReason(t, err, ReasonNonceReused)
	log, err = s.ListAuditRecords(AuditQuery{Actor: "alice"})
	check(t, err)
	if len(log.Items) != 1 || log.Items[0].ErrorReason != ReasonPermissionDenied || log.Items[0].Outcome != AuditDenied {
		t.Fatal("denial missing")
	}
}

func TestRotation(t *testing.T) {
	dir, input := t.TempDir(), t.TempDir()
	var revoked string
	opts := StoreOptions{SecretsDir: input, OnKeyRevoked: func(id string) { revoked = id }}
	s := openTest(t, dir, opts)
	bootstrap(t, s)
	keys := make([]KeyRecord, 0, 2)
	for range 2 {
		pending, err := s.RequestKey("alice", KeyRequest{Subject: "ci", Role: RoleOperator, AuthScheme: AuthSchemeHKDFHMACSHA256})
		check(t, err)
		path := filepath.Join(input, pending.RequestID+".key")
		for _, data := range []string{"", "malformed", masterHex} {
			if data != "" {
				writeFile(t, path, []byte(data))
			}
			if data == masterHex {
				check(t, os.Chmod(path, 0o644))
			}
			_, err = s.ApproveKey(pending.RequestID, "bob")
			wantReason(t, err, ReasonKeyMaterialUnavailable)
			got, getErr := s.GetKeyRequest(pending.RequestID)
			check(t, getErr)
			if got.State != KeyStatePending {
				t.Fatal("failed approval changed state")
			}
		}
		check(t, os.Chmod(path, 0o600))
		active, err := s.ApproveKey(pending.RequestID, "bob")
		check(t, err)
		keys = append(keys, active)
	}
	buf := s.secrets[keys[0].KeyID].secret
	check(t, s.Close())
	if !bytes.Equal(buf, make([]byte, 32)) {
		t.Fatal("close retained secret")
	}
	s = openTest(t, dir, opts)
	a := Authenticator{Store: s, Audience: "exit-lab"}
	for _, key := range keys {
		req := signed(t, key, nil, OpStartRun, saltHex)
		req.Headers["x-georoute-salt"] = []string{strings.Repeat("0", 32)}
		_, err := a.VerifyAndAuthorize(req)
		wantReason(t, err, ReasonAuthenticationFailed)
		req.Headers["x-georoute-salt"] = []string{saltHex}
		_, err = a.VerifyAndAuthorize(req)
		check(t, err)
	}
	id := keys[0].KeyID
	buf = s.secrets[id].secret
	check(t, s.RevokeKey(id))
	if _, err := os.Lstat(s.secretPath(id)); !errors.Is(err, os.ErrNotExist) || revoked != id || !bytes.Equal(buf, make([]byte, 32)) {
		t.Fatal("revocation incomplete")
	}
	_, err := a.VerifyAndAuthorize(signed(t, keys[0], nil, OpStartRun, saltHex))
	wantReason(t, err, ReasonAuthenticationFailed)
	_, err = a.VerifyAndAuthorize(signed(t, keys[1], nil, OpStartRun, strings.Repeat("1", 32)))
	check(t, err)
}

func TestConcurrentGuards(t *testing.T) {
	defer goleak.VerifyNone(t)
	s := openTest(t, t.TempDir(), StoreOptions{})
	priv := bootstrap(t, s)
	key, ok := s.active("key1")
	if !ok {
		t.Fatal("missing key")
	}
	a := Authenticator{Store: s, Audience: "exit-lab"}
	req := signed(t, key, priv, OpRequestKey, saltHex)
	var wg sync.WaitGroup
	results := make(chan error, 32)
	for range 32 {
		wg.Go(func() {
			_, err := a.VerifyAndAuthorize(req)
			results <- err
		})
	}
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		} else {
			wantReason(t, err, ReasonNonceReused)
		}
	}
	if winners != 1 {
		t.Fatalf("winners: %d", winners)
	}
	t.Run("idempotency", func(t *testing.T) {
		testConcurrentMutation(t, a, key, priv)
	})
}

func testConcurrentMutation(t *testing.T, a Authenticator, key KeyRecord, priv ed25519.PrivateKey) {
	t.Helper()
	want := StoredResponse{
		Status: 202, Body: []byte(`{"id":"run-1"}`), ContentType: "application/json", Location: "/v1/runs/run-1",
	}
	var executions atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 32 {
		req := signed(t, key, priv, OpRequestKey, fmt.Sprintf("%032x", i))
		wg.Go(func() {
			<-start
			result, err := a.VerifyAndAuthorize(req)
			if err != nil {
				t.Error(err)

				return
			}
			got, err := a.Store.BeginIdempotency(result.Scope, result.Binding)
			switch {
			case err != nil:
				var problem *Error
				if !errors.As(err, &problem) || problem.Reason != ReasonIdempotencyInProgress {
					t.Error(err)
				}
			case got != nil:
				checkStoredResponse(t, got, want)
			default:
				executions.Add(1)
				if err := a.Store.CompleteIdempotency(result.Scope, result.Binding, want); err != nil {
					t.Error(err)
				}
			}
		})
	}
	close(start)
	wg.Wait()
	if executions.Load() != 1 {
		t.Fatalf("executions: %d", executions.Load())
	}
	retry, err := a.VerifyAndAuthorize(signed(t, key, priv, OpRequestKey, fmt.Sprintf("%032x", 32)))
	check(t, err)
	got, err := a.Store.BeginIdempotency(retry.Scope, retry.Binding)
	check(t, err)
	checkStoredResponse(t, got, want)
	if executions.Load() != 1 {
		t.Fatal("retry executed the mutation again")
	}
}

func checkStoredResponse(t *testing.T, got *StoredResponse, want StoredResponse) {
	t.Helper()
	if got == nil || got.Status != want.Status || got.Location != want.Location ||
		got.ContentType != want.ContentType || !bytes.Equal(got.Body, want.Body) {
		t.Errorf("stored response: got %+v, want %+v", got, want)
	}
}

func TestRestart(t *testing.T) {
	now := instant()
	opts := StoreOptions{Clock: func() time.Time { return now }}
	dir := t.TempDir()
	s := openTest(t, dir, opts)
	check(t, s.CheckAndRegisterNonce("key", "alice", saltHex, now))
	scope := IdempotencyScope{"alice", "exit-lab", OpStartRun, idemID}
	b := Binding{emptyDigest, "POST /georoute.v1.ControlPlaneService/StartRun", WireProtocolGRPCProtobuf}
	for _, wire := range []WireProtocol{WireProtocolLocal, "unknown"} {
		bad := b
		bad.WireProtocol = wire
		_, err := s.BeginIdempotency(scope, bad)
		wantReason(t, err, ReasonInvalidArgument)
	}
	response := StoredResponse{Status: 0, Body: []byte("done")}
	wantReason(t, s.CompleteIdempotency(scope, b, response), ReasonNotFound)
	got, err := s.BeginIdempotency(scope, b)
	check(t, err)
	if got != nil {
		t.Fatal("new request replayed")
	}
	httpBinding := b
	httpBinding.WireProtocol = WireProtocolHTTPJSON
	wantReason(t, s.CompleteIdempotency(scope, httpBinding, response), ReasonIdempotencyKeyReused)
	check(t, s.CompleteIdempotency(scope, b, response))
	wantReason(t, s.CompleteIdempotency(scope, b, response), ReasonRequestNotPending)
	response.Body[0] = 'X'
	other := scope
	other.IdempotencyKey = uuid.NewString()
	_, err = s.BeginIdempotency(other, b)
	check(t, err)
	check(t, s.Close())
	for range 2 {
		s = openTest(t, dir, opts)
		wantReason(t, s.CheckAndRegisterNonce("key", "alice", saltHex, now), ReasonNonceReused)
		got, err = s.BeginIdempotency(scope, b)
		check(t, err)
		if got == nil || string(got.Body) != "done" {
			t.Fatal("missing response")
		}
		_, err = s.BeginIdempotency(other, b)
		wantReason(t, err, ReasonOutcomeUnknown)
		for _, changed := range []Binding{httpBinding, {bodyDigest2, b.SignedOperation, b.WireProtocol}, {emptyDigest, "POST /other", b.WireProtocol}} {
			_, err = s.BeginIdempotency(scope, changed)
			wantReason(t, err, ReasonIdempotencyKeyReused)
		}
		check(t, s.Close())
	}
	s = openTest(t, dir, opts)
	now = now.Add(MinNonceTTL)
	check(t, s.CheckAndRegisterNonce("key", "alice", saltHex, now))
	now = now.Add(MinIdempotencyTTL)
	got, err = s.BeginIdempotency(scope, b)
	check(t, err)
	if got != nil {
		t.Fatal("expired record retained")
	}
	_, err = s.BeginIdempotency(other, b)
	wantReason(t, err, ReasonOutcomeUnknown)
}

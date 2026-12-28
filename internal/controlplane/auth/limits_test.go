package auth

import (
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestQuotas(t *testing.T) {
	s := openTest(t, t.TempDir(), StoreOptions{})
	scope := IdempotencyScope{"alice", "exit-lab", OpStartRun, idemID}
	b := Binding{emptyDigest, "POST /v1/runs", WireProtocolHTTPJSON}
	for i := range MaxNonces {
		if i == MaxNonces/PerPrincipalQuotaDivisor {
			wantReason(t, s.CheckAndRegisterNonce("key", "alice", saltHex, instant()), ReasonResourceExhausted)
			_, err := s.BeginIdempotency(scope, b)
			wantReason(t, err, ReasonResourceExhausted)
		}
		id := strconv.Itoa(i)
		s.state.Nonces[id] = nonceRecord{Principal: "alice", Registered: instant()}
		s.state.Mutations[id] = mutation{Scope: scope, State: inProgress, Binding: b}
	}
	wantReason(t, s.CheckAndRegisterNonce("key", "bob", saltHex, instant()), ReasonUnavailable)
	scope.PrincipalID = "bob"
	_, err := s.BeginIdempotency(scope, b)
	wantReason(t, err, ReasonUnavailable)
	clear(s.state.Nonces)
	clear(s.state.Mutations)
	wantReason(t, s.CheckAndRegisterNonce("", "alice", saltHex, instant()), ReasonInvalidArgument)
	wantReason(t, s.CheckAndRegisterNonce("key", ReservedLocalActor, saltHex, instant()), ReasonInvalidArgument)
	wantReason(t, s.CheckAndRegisterNonce("key", "alice", "x", instant()), ReasonInvalidArgument)
	_, err = s.RequestKey(ReservedLocalActor, KeyRequest{})
	wantReason(t, err, ReasonInvalidArgument)
	_, err = s.ListAuditRecords(AuditQuery{Limit: MaxAuditLimit + 1})
	wantReason(t, err, ReasonInvalidArgument)
}

func TestClosedStore(t *testing.T) {
	s := openTest(t, t.TempDir(), StoreOptions{})
	check(t, s.Close())
	check(t, s.Close())
	_, err := s.BootstrapKeys("")
	wantReason(t, err, ReasonUnavailable)
	wantReason(t, s.RecoverAdminKeys(""), ReasonUnavailable)
	_, err = s.RequestKey("alice", KeyRequest{})
	wantReason(t, err, ReasonUnavailable)
	_, err = s.GetKeyRequest("")
	wantReason(t, err, ReasonUnavailable)
	_, err = s.ApproveKey("", "")
	wantReason(t, err, ReasonUnavailable)
	wantReason(t, s.RevokeKey(""), ReasonUnavailable)
	wantReason(t, s.AppendAudit(AuditRecord{}), ReasonUnavailable)
	_, err = s.ListKeys(0, "")
	wantReason(t, err, ReasonUnavailable)
	_, err = s.ListAuditRecords(AuditQuery{})
	wantReason(t, err, ReasonUnavailable)
	wantReason(t, s.CheckAndRegisterNonce("key", "alice", saltHex, instant()), ReasonUnavailable)
	_, err = s.BeginIdempotency(IdempotencyScope{}, Binding{})
	wantReason(t, err, ReasonUnavailable)
	err = s.CompleteIdempotency(IdempotencyScope{}, Binding{}, StoredResponse{})
	wantReason(t, err, ReasonUnavailable)
	a := Authenticator{Store: s, Audience: "exit-lab"}
	req := AuthRequest{WireProtocol: WireProtocolHTTPJSON, Operation: OpGetHealth, Headers: readHeaders()}
	_, err = a.VerifyAndAuthorize(req)
	wantReason(t, err, ReasonUnavailable)
	a.Store = nil
	_, err = a.VerifyAndAuthorize(req)
	wantReason(t, err, ReasonUnavailable)
}

func TestDamagedState(t *testing.T) {
	for _, damage := range []func(*Store){
		func(s *Store) { s.state.Keys["bad"] = KeyRecord{State: "unknown"} },
		func(s *Store) { s.state.Mutations["bad"] = mutation{State: complete} },
		func(s *Store) { s.state.Pending = &auditCommit{Offset: -1} },
		func(s *Store) { s.state.Nonces["key:"+saltHex] = nonceRecord{Principal: "alice"} },
	} {
		dir := t.TempDir()
		s := openTest(t, dir, StoreOptions{})
		damage(s)
		check(t, s.save())
		check(t, s.Close())
		_, err := OpenStore(dir, s.options)
		wantReason(t, err, ReasonUnavailable)
	}
	dir := t.TempDir()
	s := openTest(t, dir, StoreOptions{})
	check(t, s.Close())
	writeFile(t, filepath.Join(dir, "audit.ndjson"), []byte("{}\n"))
	_, err := OpenStore(dir, s.options)
	wantReason(t, err, ReasonUnavailable)
}

func TestInterruptedMutationDoesNotExpire(t *testing.T) {
	now := instant()
	s := openTest(t, t.TempDir(), StoreOptions{Clock: func() time.Time { return now }})
	scope := IdempotencyScope{"alice", "exit-lab", OpStartRun, idemID}
	b := Binding{emptyDigest, "POST /v1/runs", WireProtocolHTTPJSON}
	_, err := s.BeginIdempotency(scope, b)
	check(t, err)
	now = now.Add(2 * MinIdempotencyTTL)
	_, err = s.BeginIdempotency(scope, b)
	wantReason(t, err, ReasonIdempotencyInProgress)
	b.WireProtocol = WireProtocolGRPCProtobuf
	_, err = s.BeginIdempotency(scope, b)
	wantReason(t, err, ReasonIdempotencyKeyReused)
}

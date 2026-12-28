package controlplane

import (
	"context"
	"encoding/json/v2"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	pb "github.com/ioplane/georoute/api/gen/georoute/v1"
	"github.com/ioplane/georoute/internal/controlplane/auth"
)

func runRPC() *pb.StartRunRequest {
	return &pb.StartRunRequest{Country: "US", Target: pb.TargetKind_TARGET_KIND_FILE, Reason: "refresh"}
}

type roleOps struct{ *testOps }

func (roleOps) Status(_ context.Context, country string) ([]CountryStatus, error) {
	return []CountryStatus{{Country: country, Ready: true}}, nil
}

func (roleOps) Targets(context.Context) ([]Target, error) {
	return []Target{{Target: "file", Country: "US"}}, nil
}

func (roleOps) Target(_ context.Context, kind TargetKind) (Target, error) {
	return Target{Target: kind, Country: "US"}, nil
}

func (o roleOps) BreakerBaselines(ctx context.Context, _ BreakerFilter) ([]BreakerBaseline, error) {
	v, err := o.BreakerBaseline(ctx, roleBreaker())
	return []BreakerBaseline{v}, err
}

func roleBreaker() BreakerKey {
	return BreakerKey{"US", "file", "default", "ipv4", "aggregate"}
}

func requests(t *testing.T, f *fixture) []proto.Message {
	t.Helper()
	key := wireBreaker(roleBreaker())
	override := func() string {
		t.Helper()
		v, err := f.svc.requestOverride(t.Context(), OverrideRequest{
			Key: roleBreaker(), CandidateSHA256: strings.Repeat("a", 64), Reason: "review",
		}, "operator")
		check(t, err)
		return v.RequestID
	}
	k, err := f.store.RequestKey("bob", auth.KeyRequest{
		Subject: "pending", Role: auth.RoleViewer, AuthScheme: auth.AuthSchemeEd25519,
		PublicKey: identity(t, "pending", auth.RoleViewer).key.PublicKey,
	})
	check(t, err)
	revoke := f.enroll(t, "revocable", auth.RoleViewer, false)
	return []proto.Message{
		&pb.GetHealthRequest{}, &pb.GetStatusRequest{Country: "US"}, &pb.GetPrincipalRequest{}, runRPC(),
		&pb.GetRunRequest{RunId: f.ops.runID}, &pb.ListPrefixesRequest{Country: "US"},
		&pb.ListBreakerBaselinesRequest{}, &pb.GetBreakerBaselineRequest{Key: key},
		&pb.ListBreakerRequestsRequest{}, &pb.RequestBreakerOverrideRequest{
			Key: key, CandidateSha256: strings.Repeat("a", 64), Reason: "review",
		},
		&pb.GetBreakerOverrideRequest{RequestId: override()},
		&pb.ApproveBreakerOverrideRequest{RequestId: override(), Reason: "review"},
		&pb.RejectBreakerOverrideRequest{RequestId: override(), Reason: "review"},
		&pb.ListTargetsRequest{}, &pb.GetTargetRequest{Target: key.GetTarget()}, &pb.ListAuditRecordsRequest{},
		&pb.ListKeysRequest{}, &pb.GetKeyRequestRequest{RequestId: k.RequestID},
		&pb.ApproveKeyRequest{RequestId: k.RequestID, Reason: "review"},
		&pb.RevokeKeyRequest{KeyId: revoke.key.KeyID, Reason: "review"},
		&pb.RequestKeyRequest{
			Subject: "guest", Role: wireRole(auth.RoleViewer),
			PublicKey: identity(t, "guest", auth.RoleViewer).key.PublicKey, Reason: "add",
		},
	}
}

func roleHTTP(t *testing.T, r route, msg proto.Message) (string, string) {
	t.Helper()
	path := strings.NewReplacer("{target_id}", "file", "{country}", "US", "{target}", "file",
		"{family}", "ipv4", "{policy}", "aggregate", "{instance}", "default").Replace(r.path)
	body := ""
	if r.method == http.MethodPost {
		body = reasonBody
	}
	switch m := msg.(type) {
	case *pb.GetStatusRequest, *pb.ListPrefixesRequest:
		path += "?country=US"
	case *pb.GetRunRequest:
		path = strings.ReplaceAll(path, "{run_id}", m.GetRunId())
	case interface{ GetRequestId() string }:
		path = strings.ReplaceAll(path, "{request_id}", m.GetRequestId())
	case *pb.RevokeKeyRequest:
		path = strings.ReplaceAll(path, "{key_id}", m.GetKeyId())
	case *pb.StartRunRequest:
		body = runBody
	case *pb.RequestBreakerOverrideRequest:
		b, err := json.Marshal(OverrideRequest{Key: roleBreaker(), CandidateSHA256: m.GetCandidateSha256(), Reason: m.GetReason()})
		check(t, err)
		body = string(b)
	case *pb.RequestKeyRequest:
		b, err := json.Marshal(KeyRequest{
			Subject: m.GetSubject(), Role: auth.RoleViewer,
			PublicKey: m.GetPublicKey(), Reason: m.GetReason(), AuthScheme: auth.AuthSchemeEd25519,
		})
		check(t, err)
		body = string(b)
	}
	return path, body
}

func TestTransportRoles(t *testing.T) {
	f := setup(t, false)
	f.svc.ops = roleOps{f.ops}
	clients := []endpoint{f.rpc(t, false, true), f.rpc(t, true, false)}
	actors := []signer{
		f.admins[0], f.enroll(t, "viewer", auth.RoleViewer, false),
		f.enroll(t, "operator", auth.RoleOperator, false), f.enroll(t, "approver", auth.RoleApprover, false),
		f.enroll(t, "auditor", auth.RoleAuditor, false), f.enroll(t, "robot", auth.RoleOperator, true),
		f.enroll(t, "audit", auth.RoleAuditor, true),
	}
	for _, a := range actors {
		checkTransportRoles(t, f, a, clients)
		for _, c := range clients {
			checkWatchRole(t, f, c, a)
		}
	}
}

func checkTransportRoles(t *testing.T, f *fixture, a signer, clients []endpoint) {
	t.Helper()
	cases := requests(t, f)
	if len(routes()) != 21 || len(cases) != len(routes()) {
		t.Fatal("route count")
	}
	// Each transport needs its own pending decisions and revocable key.
	mutations := make([][]proto.Message, len(clients))
	for i := range clients {
		mutations[i] = cases
		if a.key.Role == auth.RoleApprover || a.key.Role == auth.RoleKeyAdmin {
			mutations[i] = requests(t, f)
		}
	}
	for i, r := range routes() {
		msg := cases[i]
		if string(msg.ProtoReflect().Descriptor().Name()) !=
			strings.TrimPrefix(string(r.op), "georoute.v1.ControlPlaneService.")+"Request" {
			t.Fatal(r.op)
		}
		path, body := roleHTTP(t, r, msg)
		data := checkRole(t, f, a, r.op, path, body)
		for j, c := range clients {
			id := ""
			if r.method == http.MethodPost {
				msg = mutations[j][i]
				id = uuid.NewString()
			}
			out, err := invoke(t, c, a, msg, id)
			if !roleAllowed(r.op, a.key.Role) {
				if detail(t, err, codes.PermissionDenied).GetReason() != pb.ErrorReason_ERROR_REASON_PERMISSION_DENIED {
					t.Fatal(err)
				}
				continue
			}
			check(t, err)
			if !matchesHTTP(t, data, cases[i], msg, out) {
				t.Fatalf("%s %s client %d: HTTP %s, RPC %v", a.key.Role, r.op, j, data, out)
			}
		}
	}
}

func roleJSON[T any](t *testing.T, data []byte) T {
	t.Helper()
	var v T
	check(t, json.Unmarshal(data, &v))
	return v
}

func matchesHTTP(t *testing.T, data []byte, httpReq, rpcReq, out proto.Message) bool {
	t.Helper()
	switch v := out.(type) {
	case *pb.GetHealthResponse:
		h := roleJSON[Health](t, data)
		return h.Live && h.Ready && v.GetLive() && v.GetReady()
	case *pb.GetStatusResponse:
		h := roleJSON[entries[CountryStatus]](t, data)
		return len(h.Items) == 1 && len(v.GetItems()) == 1 && h.Items[0].Country == "US" &&
			v.GetItems()[0].GetCountry() == h.Items[0].Country
	case *pb.GetPrincipalResponse:
		h := roleJSON[principalInfo](t, data)
		return h.Principal != "" && v.GetPrincipal() == h.Principal && v.GetKeyId() == h.KeyID &&
			len(h.Roles) == 1 && len(v.GetRoles()) == 1 && v.GetRoles()[0] == wireRole(h.Roles[0])
	case *pb.StartRunResponse:
		h := roleJSON[Run](t, data)
		r := v.GetRun()
		return h.RunID == r.GetRunId() && h.Country == "US" && r.GetCountry() == h.Country &&
			h.Target == "file" && targetText(r.GetTarget()) == h.Target &&
			h.State == "accepted" && r.GetState() == pb.RunState_RUN_STATE_ACCEPTED
	case *pb.GetRunResponse:
		h := roleJSON[Run](t, data)
		return h.RunID == rpcReq.(*pb.GetRunRequest).GetRunId() && h.RunID == v.GetRun().GetRunId()
	case *pb.ListPrefixesResponse:
		h := roleJSON[PrefixPage](t, data)
		return h.RunID != "" && h.RunID == v.GetRunId() && len(h.Items) > 0 &&
			slices.EqualFunc(h.Items, v.GetItems(), func(p Prefix, r *pb.Prefix) bool {
				return p.Prefix == r.GetPrefix() && wireFamily(p.Family) == r.GetFamily() && wirePolicy(p.Policy) == r.GetPolicy()
			})
	case *pb.ListBreakerBaselinesResponse:
		h := roleJSON[entries[BreakerBaseline]](t, data)
		return len(h.Items) == 1 && len(v.GetItems()) == 1 && proto.Equal(wireBreaker(h.Items[0].Key), v.GetItems()[0].GetKey())
	case *pb.GetBreakerBaselineResponse:
		h := roleJSON[BreakerBaseline](t, data)
		return h.Key == roleBreaker() && proto.Equal(wireBreaker(h.Key), v.GetBaseline().GetKey())
	case *pb.ListTargetsResponse:
		h := roleJSON[entries[Target]](t, data)
		return len(h.Items) == 1 && len(v.GetItems()) == 1 && targetText(v.GetItems()[0].GetTarget()) == h.Items[0].Target
	case *pb.GetTargetResponse:
		h := roleJSON[Target](t, data)
		return h.Target == "file" && targetText(v.GetTarget().GetTarget()) == h.Target
	case *pb.ListBreakerRequestsResponse:
		items := roleJSON[page[BreakerOverride]](t, data).Items
		return len(items) > 0 && slices.EqualFunc(items, v.GetItems(), func(o BreakerOverride, r *pb.BreakerOverride) bool {
			return o.RequestID == r.GetRequestId() && wireOverrideState(o.State) == r.GetState() &&
				o.CandidateSHA256 == r.GetCandidateSha256()
		})
	case *pb.ListAuditRecordsResponse:
		items := roleJSON[page[auth.AuditRecord]](t, data).Items
		return len(items) > 0 && slices.EqualFunc(items, v.GetItems(), func(a auth.AuditRecord, r *pb.AuditRecord) bool {
			return a.RecordID == r.GetRecordId() && a.Actor == r.GetActor() && string(a.Operation) == r.GetOperation() &&
				"AUDIT_OUTCOME_"+strings.ToUpper(string(a.Outcome)) == r.GetOutcome().String()
		})
	case *pb.ListKeysResponse:
		items := roleJSON[page[auth.KeyRecord]](t, data).Items
		return len(items) > 0 && slices.EqualFunc(items, v.GetItems(), func(k auth.KeyRecord, r *pb.Key) bool {
			return k.KeyID == r.GetKeyId() && k.Principal == r.GetPrincipal() &&
				wireRole(k.Role) == r.GetRole() && wireState(k.State) == r.GetState()
		})
	case interface{ GetOverride() *pb.BreakerOverride }:
		h := roleJSON[BreakerOverride](t, data)
		o := v.GetOverride()
		return matchesRequestIDs(httpReq, rpcReq, h.RequestID, o.GetRequestId()) &&
			h.State != "" && wireOverrideState(h.State) == o.GetState() && h.CandidateSHA256 == o.GetCandidateSha256()
	case interface{ GetKey() *pb.Key }:
		h := roleJSON[auth.KeyRecord](t, data)
		k := v.GetKey()
		if req, ok := rpcReq.(*pb.RevokeKeyRequest); ok {
			return h.KeyID == httpReq.(*pb.RevokeKeyRequest).GetKeyId() && k.GetKeyId() == req.GetKeyId() &&
				h.State == auth.KeyStateRevoked && k.GetState() == wireState(h.State)
		}
		return matchesRequestIDs(httpReq, rpcReq, h.RequestID, k.GetRequestId()) &&
			h.Principal != "" && h.Principal == k.GetPrincipal() && h.State != "" && wireState(h.State) == k.GetState()
	default:
		t.Fatalf("unhandled response %T", out)
		return false
	}
}

func matchesRequestIDs(httpReq, rpcReq proto.Message, httpID, rpcID string) bool {
	type identified interface{ GetRequestId() string }
	if req, ok := httpReq.(identified); ok {
		return httpID == req.GetRequestId() && rpcID == rpcReq.(identified).GetRequestId()
	}
	return uuidPattern.MatchString(httpID) && uuidPattern.MatchString(rpcID)
}

func checkWatchRole(t *testing.T, f *fixture, c endpoint, a signer) {
	t.Helper()
	ctx, cancel := context.WithTimeout(signed(t, a, "WatchEvents", nil, ""), readTimeout)
	defer cancel()
	stream, err := c.client.WatchEvents(ctx, &pb.WatchEventsRequest{})
	check(t, err)
	_, err = stream.Header()
	check(t, err)
	f.svc.events.Publish(Event{Type: EventTypeCycle, Run: &Run{RunID: f.ops.runID}})
	msg, err := stream.Recv()
	check(t, err)
	if msg.GetEvent().GetRun().GetRunId() != f.ops.runID {
		t.Fatal(msg)
	}
}

func TestProtocolBinding(t *testing.T) {
	f := setup(t, false)
	a := f.enroll(t, "operator", auth.RoleOperator, true)
	clients := []endpoint{f.rpc(t, false, false), f.rpc(t, true, false)}
	for i, c := range clients {
		id := uuid.NewString()
		first, err := invoke(t, c, a, runRPC(), id)
		check(t, err)
		second, err := invoke(t, clients[1-i], a, runRPC(), id)
		check(t, err)
		if !proto.Equal(first, second) {
			t.Fatal("different replay")
		}
		conflict := f.send(t, f.request(t, a, runsPath, runBody, id), http.StatusConflict)
		if !strings.Contains(string(conflict), string(auth.ReasonIdempotencyKeyReused)) {
			t.Fatal(string(conflict))
		}
		id = uuid.NewString()
		f.send(t, f.request(t, a, runsPath, runBody, id), http.StatusAccepted)
		_, err = invoke(t, c, a, runRPC(), id)
		if detail(t, err, codes.FailedPrecondition).GetReason() != wireReason(auth.ReasonIdempotencyKeyReused) {
			t.Fatal(err)
		}
	}
	if f.ops.calls.Load() != 4 {
		t.Fatal(f.ops.calls.Load())
	}
	id := uuid.NewString()
	m := &pb.GetBreakerOverrideRequest{RequestId: uuid.NewString()}
	req := &pb.RejectBreakerOverrideRequest{RequestId: m.GetRequestId(), Reason: "review"}
	reviewer := f.enroll(t, "reviewer", auth.RoleApprover, false)
	_, err := invoke(t, clients[0], reviewer, req, id)
	_, again := invoke(t, clients[1], reviewer, req, id)
	if !proto.Equal(detail(t, err, codes.NotFound), detail(t, again, codes.NotFound)) {
		t.Fatal("changed status")
	}
}

func TestRPCStorm(t *testing.T) {
	for _, mode := range []string{"TLS", "UDS", "Mixed"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t, false)
			a := f.enroll(t, "operator", auth.RoleOperator, false)
			clients := []endpoint{f.rpc(t, mode == "UDS", false)}
			if mode == "Mixed" {
				clients = append(clients, f.rpc(t, true, false))
			}
			t.Run("Replay", func(t *testing.T) { runStorm(t, f, clients, a, true) })
			t.Run("Idempotency", func(t *testing.T) { runStorm(t, f, clients, a, false) })
		})
	}
}

func runStorm(t *testing.T, f *fixture, clients []endpoint, a signer, replay bool) {
	t.Helper()
	type result struct {
		resp *pb.StartRunResponse
		err  error
	}
	resetLimit(f, a)
	before := f.ops.calls.Load()
	id := uuid.NewString()
	req := runRPC()
	body := wire(t, req)
	ctx := signed(t, a, "StartRun", body, id)
	results := make(chan result, 32)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range cap(results) {
		signedCtx := ctx
		if !replay {
			signedCtx = signed(t, a, "StartRun", body, id)
		}
		wg.Go(func() {
			<-start
			resp, err := clients[i%len(clients)].client.StartRun(signedCtx, req)
			results <- result{resp, err}
		})
	}
	close(start)
	wg.Wait()
	close(results)
	var first *pb.StartRunResponse
	success := 0
	for r := range results {
		switch {
		case r.err == nil:
			if r.resp.GetRun().GetRunId() != f.ops.runID || first != nil && !proto.Equal(first, r.resp) {
				t.Fatalf("unexpected response: %v, first: %v", r.resp, first)
			}
			first = r.resp
			success++
		case replay:
			if detail(t, r.err, codes.Unauthenticated).GetReason() != pb.ErrorReason_ERROR_REASON_NONCE_REUSED {
				t.Fatal(r.err)
			}
		case status.Code(r.err) != codes.Aborted && status.Code(r.err) != codes.ResourceExhausted:
			t.Fatal(r.err)
		}
	}
	if success == 0 || replay && success != 1 {
		t.Fatalf("successes: %d", success)
	}
	if !replay {
		resetLimit(f, a)
		for _, client := range clients {
			stored, err := invoke(t, client, a, req, id)
			check(t, err)
			if !proto.Equal(first, stored) {
				t.Fatalf("stored response: %v, first: %v", stored, first)
			}
		}
	}
	if calls := f.ops.calls.Load() - before; calls != 1 {
		t.Fatalf("mutations: %d", calls)
	}
}

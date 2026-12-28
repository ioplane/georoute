package controlplane

import (
	"context"
	"encoding/json/v2"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ioplane/georoute/internal/controlplane/auth"
)

func TestHTTPRoleMatrix(t *testing.T) {
	f := setup(t, false)
	actors := []signer{
		f.admins[0], f.enroll(t, "reader", auth.RoleViewer, false),
		f.enroll(t, "operator", auth.RoleOperator, true), f.enroll(t, "reviewer", auth.RoleApprover, false),
		f.enroll(t, "auditor", auth.RoleAuditor, true),
	}
	for _, a := range actors {
		checkTransportRoles(t, f, a, nil)
	}
}

func resetLimit(f *fixture, a signer) {
	f.svc.limits.mu.Lock()
	delete(f.svc.limits.byPrincipal, a.key.Principal)
	f.svc.limits.mu.Unlock()
}

func checkRole(t *testing.T, f *fixture, a signer, op auth.Operation, path, body string) []byte {
	t.Helper()
	resetLimit(f, a)
	if !roleAllowed(op, a.key.Role) {
		data := f.call(t, a, path, body, http.StatusForbidden)
		var problem auth.ProblemDetails
		check(t, json.Unmarshal(data, &problem))
		if problem.Reason != auth.ReasonPermissionDenied {
			t.Fatalf("%s %s: %s", a.key.Role, op, data)
		}
		return nil
	}
	want := http.StatusOK
	if op == auth.OpStartRun || op == auth.OpRequestBreakerOverride || op == auth.OpRequestKey {
		want = http.StatusAccepted
	}
	return f.call(t, a, path, body, want)
}

func roleAllowed(op auth.Operation, role auth.Role) bool {
	switch op {
	case auth.OpGetHealth, auth.OpGetStatus, auth.OpGetPrincipal, auth.OpListPrefixes,
		auth.OpListBreakerBaselines, auth.OpGetBreakerBaseline, auth.OpListTargets, auth.OpGetTarget, auth.OpWatchEvents:
		return true
	case auth.OpStartRun, auth.OpGetRun, auth.OpRequestBreakerOverride:
		return role == auth.RoleOperator
	case auth.OpApproveBreakerOverride, auth.OpRejectBreakerOverride:
		return role == auth.RoleApprover
	case auth.OpListBreakerRequests, auth.OpGetBreakerOverride:
		return role == auth.RoleApprover || role == auth.RoleOperator
	case auth.OpListAuditRecords:
		return role == auth.RoleAuditor
	case auth.OpGetKeyRequest, auth.OpListKeys:
		return role == auth.RoleAuditor || role == auth.RoleKeyAdmin
	case auth.OpRequestKey, auth.OpApproveKey, auth.OpRevokeKey:
		return role == auth.RoleKeyAdmin
	}
	return false
}

func TestRestartOutcome(t *testing.T) {
	f := setup(t, false)
	a := f.enroll(t, "operator", auth.RoleOperator, false)
	idem := uuid.NewString()
	scope := auth.IdempotencyScope{
		PrincipalID: a.key.Principal, Audience: audience,
		Operation: auth.OpStartRun, IdempotencyKey: idem,
	}
	binding := auth.Binding{
		WireProtocol: auth.WireProtocolHTTPJSON, SignedOperation: "POST " + runsPath,
		BodySHA256: auth.BodyDigestHex([]byte(runBody)),
	}
	_, err := f.store.BeginIdempotency(scope, binding)
	check(t, err)
	check(t, f.store.Close())
	store, err := auth.OpenStore(f.dir, auth.StoreOptions{SecretsDir: f.dir})
	check(t, err)
	f.store = store
	f.svc.verifier.Store = store
	b := f.send(t, f.request(t, a, runsPath, runBody, idem), http.StatusInternalServerError)
	if !strings.Contains(string(b), string(auth.ReasonOutcomeUnknown)) || f.ops.calls.Load() != 0 {
		t.Fatal(string(b))
	}
}

func TestOverrideGuards(t *testing.T) {
	f := setup(t, false)
	for _, reason := range []string{"empty_next", "corrupt_baseline", "family_mismatch"} {
		f.svc.ops = blockedOps{reason: reason}
		err := f.svc.candidate(t.Context(), BreakerKey{}, "digest")
		if failure(err).Reason != auth.ReasonOverrideForbidden {
			t.Fatal(reason, err)
		}
	}
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Minute))
	defer cancel()
	_, err := f.svc.apply(ctx, auth.OpStartRun, Input{}, "alice")
	if failure(err).Reason != auth.ReasonDeadlineExceeded {
		t.Fatal(err)
	}
}

type blockedOps struct {
	Operations

	reason string
}

func (b blockedOps) BreakerBaseline(context.Context, BreakerKey) (BreakerBaseline, error) {
	return BreakerBaseline{LastDecision: &BreakerDecision{Reason: b.reason, CandidateSHA256: "digest"}}, nil
}

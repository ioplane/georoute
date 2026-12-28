package auth

import (
	"errors"
	"maps"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
)

func TestMapping(t *testing.T) {
	for _, tc := range []struct {
		reason ErrorReason
		status int
		code   codes.Code
	}{
		{"INVALID_ARGUMENT", 400, codes.InvalidArgument},
		{"IDEMPOTENCY_KEY_INVALID", 400, codes.InvalidArgument},
		{"CURSOR_INVALID", 400, codes.InvalidArgument},
		{"CONTENT_ENCODING_FORBIDDEN", 400, codes.Unknown},
		{"AUTHENTICATION_FAILED", 401, codes.Unauthenticated},
		{"NONCE_REUSED", 401, codes.Unauthenticated},
		{"PERMISSION_DENIED", 403, codes.PermissionDenied},
		{"SOD_SAME_PRINCIPAL", 403, codes.PermissionDenied},
		{"NOT_FOUND", 404, codes.NotFound},
		{"ALREADY_EXISTS", 409, codes.AlreadyExists},
		{"RUN_IN_PROGRESS", 409, codes.Aborted},
		{"IDEMPOTENCY_IN_PROGRESS", 409, codes.Aborted},
		{"IDEMPOTENCY_KEY_REUSED", 409, codes.FailedPrecondition},
		{"REQUEST_NOT_PENDING", 412, codes.FailedPrecondition},
		{"REQUEST_EXPIRED", 412, codes.FailedPrecondition},
		{"CANDIDATE_MISMATCH", 412, codes.FailedPrecondition},
		{"OVERRIDE_FORBIDDEN", 412, codes.FailedPrecondition},
		{"BREAKER_BLOCKED", 412, codes.FailedPrecondition},
		{"KEY_MATERIAL_UNAVAILABLE", 412, codes.FailedPrecondition},
		{"PAYLOAD_TOO_LARGE", 413, codes.ResourceExhausted},
		{"UNSUPPORTED_MEDIA_TYPE", 415, codes.Unknown},
		{"RESOURCE_EXHAUSTED", 429, codes.ResourceExhausted},
		{"INTERNAL", 500, codes.Internal},
		{"OUTCOME_UNKNOWN", 500, codes.Internal},
		{"UNAVAILABLE", 503, codes.Unavailable},
		{"DEADLINE_EXCEEDED", 504, codes.DeadlineExceeded},
	} {
		e := failure(tc.reason)
		e.Violations = make([]FieldViolation, 40)
		p := e.Problem(idemID)
		code, ok := e.GRPCCode()
		want := 0
		if tc.status == 400 {
			want = 32
		}
		urn := "urn:georoute:problem:" + strings.ToLower(strings.ReplaceAll(string(tc.reason), "_", "-"))
		if p.Status != tc.status || code != tc.code || ok != (tc.code != codes.Unknown) || len(p.Errors) != want ||
			p.Instance != "urn:uuid:"+idemID || p.RequestID != idemID || p.Type != urn ||
			p.Title == "" || p.Reason != tc.reason || p.Detail == "" || !strings.Contains(e.Error(), string(tc.reason)) {
			t.Fatalf("mapping %s: %+v %v", tc.reason, p, code)
		}
	}
}

func TestRoles(t *testing.T) {
	roles := []Role{RoleViewer, RoleOperator, RoleApprover, RoleAuditor, RoleKeyAdmin}
	for _, tc := range []struct {
		op    Operation
		grant string
	}{
		{OpGetHealth, "yyyyy"},
		{OpGetStatus, "yyyyy"},
		{OpGetPrincipal, "yyyyy"},
		{OpStartRun, "-y---"},
		{OpGetRun, "-y---"},
		{OpListPrefixes, "yyyyy"},
		{OpListBreakerBaselines, "yyyyy"},
		{OpGetBreakerBaseline, "yyyyy"},
		{OpListBreakerRequests, "-yy--"},
		{OpRequestBreakerOverride, "-y---"},
		{OpGetBreakerOverride, "-yy--"},
		{OpApproveBreakerOverride, "--y--"},
		{OpRejectBreakerOverride, "--y--"},
		{OpListTargets, "yyyyy"},
		{OpGetTarget, "yyyyy"},
		{OpListAuditRecords, "---y-"},
		{OpListKeys, "---yy"},
		{OpRequestKey, "----y"},
		{OpGetKeyRequest, "---yy"},
		{OpApproveKey, "----y"},
		{OpRevokeKey, "----y"},
		{OpWatchEvents, "yyyyy"},
	} {
		for i, role := range roles {
			actor := Principal{ID: "alice", Role: role, AuthScheme: AuthSchemeEd25519}
			err := Authorize(actor, tc.op, "bob")
			if tc.grant[i] == 'y' {
				check(t, err)
			} else {
				wantReason(t, err, ReasonPermissionDenied)
			}
			actor.AuthScheme = AuthSchemeHKDFHMACSHA256
			if role == RoleKeyAdmin || role == RoleApprover {
				wantReason(t, Authorize(actor, tc.op, "bob"), ReasonPermissionDenied)
			}
		}
	}
	for _, actor := range []Principal{{}, {ID: "alice", Role: "other"}, {ID: ReservedLocalActor, Role: RoleKeyAdmin}} {
		wantReason(t, Authorize(actor, OpGetStatus, ""), ReasonPermissionDenied)
	}
	for _, id := range []string{"first", "second"} {
		actor := Principal{ID: "alice", Role: RoleKeyAdmin, KeyID: id}
		wantReason(t, Authorize(actor, OpApproveKey, "alice"), ReasonSoDSamePrincipal)
		wantReason(t, Authorize(actor, OpApproveKey, ""), ReasonSoDSamePrincipal)
		actor.Role = RoleApprover
		wantReason(t, Authorize(actor, OpApproveBreakerOverride, "alice"), ReasonSoDSamePrincipal)
		wantReason(t, Authorize(actor, "unknown", ""), ReasonPermissionDenied)
	}
}

func readHeaders() map[string][]string {
	return map[string][]string{
		"x-georoute-key-id": {"alice"}, "x-georoute-auth-scheme": {"ed25519"},
		"x-georoute-timestamp": {"2026-12-28T12:00:00Z"}, "x-georoute-signature": {strings.Repeat("0", 128)},
		"x-georoute-nonce": {saltHex}, "Accept": {"one", "two"},
	}
}

func TestHeaders(t *testing.T) {
	h := readHeaders()
	_, err := ParseHeaders(h, false)
	check(t, err)
	for name, values := range map[string][]string{
		"X-Georoute-Nonce": {saltHex}, "x-georoute-nonce": {saltHex, saltHex},
		"x-georoute-key-id": {ReservedKeyID}, "x-georoute-salt": {""}, "x-georoute-auth-scheme": {"unknown"},
		"x-georoute-signature": {strings.Repeat("A", 128)}, "X-Georoute-Extra": {"a", "b"},
	} {
		input := maps.Clone(h)
		input[name] = values
		_, err = ParseHeaders(input, false)
		wantReason(t, err, ReasonAuthenticationFailed)
	}
	for _, stamp := range []string{"2026-12-28T12:00:00.0Z", "2026-12-28T12:00:00+00:00", " 2026-12-28T12:00:00Z"} {
		input := maps.Clone(h)
		input["x-georoute-timestamp"] = []string{stamp}
		_, err = ParseHeaders(input, false)
		wantReason(t, err, ReasonAuthenticationFailed)
	}
	for _, tc := range []struct {
		code   ViolationCode
		values []string
		write  bool
	}{
		{ViolationRequired, nil, true},
		{ViolationForbidden, []string{""}, false},
		{ViolationForbidden, []string{idemID}, false},
		{ViolationInvalidFormat, []string{strings.ToUpper(idemID)}, true},
		{ViolationDuplicate, []string{idemID, idemID}, true},
	} {
		input := maps.Clone(h)
		if tc.values != nil {
			input[idemHeader] = tc.values
		}
		_, err = ParseHeaders(input, tc.write)
		wantReason(t, err, ReasonIdempotencyKeyInvalid)
		var problem *Error
		if !errors.As(err, &problem) {
			t.Fatal(err)
		}
		v := problem.Violations[0]
		if v.Field != idemHeader || v.Code != tc.code {
			t.Fatal(v)
		}
	}
	h[idemHeader] = []string{idemID}
	h["Idempotency-Key"] = []string{idemID}
	_, err = ParseHeaders(h, true)
	wantReason(t, err, ReasonIdempotencyKeyInvalid)
	delete(h, "Idempotency-Key")
	h["x-georoute-auth-scheme"] = []string{string(AuthSchemeHKDFHMACSHA256)}
	_, err = ParseHeaders(h, true)
	wantReason(t, err, ReasonAuthenticationFailed)
}

func FuzzParseHeaders(f *testing.F) {
	f.Add("X-Georoute-Nonce", saltHex, false)
	f.Add("idempotency-key", idemID, true)
	f.Fuzz(func(t *testing.T, name, value string, mutation bool) {
		h := readHeaders()
		h[name] = append(h[name], value)
		got, err := ParseHeaders(h, mutation)
		if err == nil && (got.Nonce != saltHex || got.KeyID != "alice" || mutation != validUUID(got.IdempotencyKey)) {
			t.Fatal("invalid signed headers accepted")
		}
	})
}

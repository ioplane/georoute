package controlplane

import (
	"math"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/ioplane/georoute/api/gen/georoute/v1"
	"github.com/ioplane/georoute/internal/controlplane/auth"
)

func wireTime(v time.Time) *timestamppb.Timestamp {
	if v.IsZero() {
		return nil
	}
	return timestamppb.New(v.UTC().Truncate(time.Second))
}

func wireReason(r auth.ErrorReason) pb.ErrorReason {
	return pb.ErrorReason(pb.ErrorReason_value["ERROR_REASON_"+string(r)])
}

func wireEnum[T ~string](v T) string { return strings.ToUpper(strings.ReplaceAll(string(v), "-", "_")) }

func wireTarget(v TargetKind) pb.TargetKind {
	return pb.TargetKind(pb.TargetKind_value["TARGET_KIND_"+wireEnum(v)])
}

func wireFamily(v string) pb.AddressFamily {
	return pb.AddressFamily(pb.AddressFamily_value["ADDRESS_FAMILY_"+wireEnum(v)])
}

func wirePolicy(v string) pb.PolicyGroup {
	return pb.PolicyGroup(pb.PolicyGroup_value["POLICY_GROUP_"+wireEnum(v)])
}

func wireScheme(v auth.AuthScheme) pb.AuthScheme {
	return pb.AuthScheme(pb.AuthScheme_value["AUTH_SCHEME_"+wireEnum(v)])
}
func wireRole(v auth.Role) pb.Role { return pb.Role(pb.Role_value["ROLE_"+wireEnum(v)]) }
func wireState(v auth.KeyState) pb.KeyState {
	return pb.KeyState(pb.KeyState_value["KEY_STATE_"+wireEnum(v)])
}

func wireOverrideState(v string) pb.OverrideState {
	return pb.OverrideState(pb.OverrideState_value["OVERRIDE_STATE_"+wireEnum(v)])
}

func optional(v string) *string {
	if v == "" {
		return nil
	}
	return &v
}

// A failed conversion invalidates the entire response before serialization.
type wireNumbers struct{ err error }

func (w *wireNumbers) number(n int) uint32 {
	if n < 0 || n > math.MaxUint32 {
		w.err = problem(auth.ReasonInternal)
		return 0
	}
	return uint32(n)
}

func (w *wireNumbers) count(v *int) *uint32 {
	if v == nil {
		return nil
	}
	return new(w.number(*v))
}

func wireList[T, U any](values []T, convert func(T) *U) []*U {
	out := make([]*U, len(values))
	for i, v := range values {
		out[i] = convert(v)
	}
	return out
}

func (w *wireNumbers) wireRun(r *Run) *pb.Run {
	if r == nil {
		return nil
	}
	return &pb.Run{
		RunId: r.RunID, Country: r.Country, Target: wireTarget(r.Target), DryRun: r.DryRun,
		State: pb.RunState(pb.RunState_value["RUN_STATE_"+wireEnum(r.State)]), FailureReason: wireReason(r.FailureReason),
		AcceptedAt: wireTime(r.AcceptedAt), StartedAt: wireTime(r.StartedAt), FinishedAt: wireTime(r.FinishedAt),
		Ipv4Prefixes: w.count(r.IPv4Prefixes), Ipv6Prefixes: w.count(r.IPv6Prefixes),
	}
}

func (w *wireNumbers) wireDestination(t Target) *pb.Target {
	return &pb.Target{
		Target: wireTarget(t.Target), Country: t.Country, Instance: t.Instance,
		Mode:    pb.TargetMode(pb.TargetMode_value["TARGET_MODE_"+wireEnum(t.Mode)]),
		LastRun: w.wireRun(t.LastRun), LastCommitAt: wireTime(t.LastCommitAt),
	}
}

func (w *wireNumbers) wireCountry(v CountryStatus) *pb.CountryStatus {
	return &pb.CountryStatus{
		Country: v.Country, Ready: v.Ready, Ipv4Prefixes: w.number(v.IPv4Prefixes),
		Ipv6Prefixes: w.number(v.IPv6Prefixes), LastSuccessAt: wireTime(v.LastSuccessAt),
		LastRun: w.wireRun(v.LastRun), Targets: wireList(v.Targets, w.wireDestination),
	}
}

func wirePrefix(v Prefix) *pb.Prefix {
	return &pb.Prefix{Prefix: v.Prefix, Family: wireFamily(v.Family), Policy: wirePolicy(v.Policy)}
}

func wireBreaker(k BreakerKey) *pb.BreakerKey {
	return &pb.BreakerKey{
		Country: k.Country, Target: wireTarget(k.Target), Instance: k.Instance,
		Family: wireFamily(k.Family), Policy: wirePolicy(k.Policy),
	}
}

func wireDecision(d *BreakerDecision) *pb.BreakerDecision {
	if d == nil {
		return nil
	}
	return &pb.BreakerDecision{
		Allowed: d.Allowed, Overridden: d.Overridden,
		Reason:    pb.BreakerReason(pb.BreakerReason_value["BREAKER_REASON_"+wireEnum(d.Reason)]),
		DropRatio: optional(d.DropRatio), ChurnRatio: optional(d.ChurnRatio), CandidateSha256: d.CandidateSHA256,
		DecidedAt: wireTime(d.DecidedAt),
	}
}

func (w *wireNumbers) wireBaseline(v BreakerBaseline) *pb.BreakerBaseline {
	t := v.Thresholds
	return &pb.BreakerBaseline{
		Key: wireBreaker(v.Key), RecordedAt: wireTime(v.RecordedAt),
		AddrCount: optional(v.AddrCount), CoverSha256: optional(v.CoverSHA256), LastDecision: wireDecision(v.LastDecision),
		Thresholds: &pb.BreakerThresholds{
			MaxDropRatio: t.MaxDropRatio, MaxChurnRatio: optional(t.MaxChurnRatio),
			MaxBaselineAgeSeconds: w.number(t.MaxBaselineAgeSeconds),
		},
	}
}

func wireOverride(v BreakerOverride) *pb.BreakerOverride {
	return &pb.BreakerOverride{
		Key: wireBreaker(v.Key), RequestId: v.RequestID, CandidateSha256: v.CandidateSHA256,
		State: wireOverrideState(v.State), RequestedBy: v.RequestedBy, RequestReason: v.RequestReason,
		RequestedAt: wireTime(v.RequestedAt), ExpiresAt: wireTime(v.ExpiresAt), DecidedBy: v.DecidedBy,
		DecisionReason: v.DecisionReason, DecidedAt: wireTime(v.DecidedAt),
	}
}

func wireKey(v auth.KeyRecord) *pb.Key {
	return &pb.Key{
		KeyId: v.KeyID, RequestId: v.RequestID, Principal: v.Principal, Role: wireRole(v.Role),
		AuthScheme: wireScheme(v.AuthScheme), PublicKey: v.PublicKey, State: wireState(v.State), RequestedBy: v.RequestedBy,
		ApprovedBy: v.ApprovedBy, CreatedAt: wireTime(v.CreatedAt), ExpiresAt: wireTime(v.ExpiresAt),
		RevokedAt: wireTime(v.RevokedAt),
	}
}

func wireAudit(v auth.AuditRecord) *pb.AuditRecord {
	return &pb.AuditRecord{
		RecordId: v.RecordID, RecordedAt: wireTime(v.RecordedAt), Actor: v.Actor, KeyId: v.KeyID,
		Action: v.Action, Operation: string(v.Operation),
		Outcome:     pb.AuditOutcome(pb.AuditOutcome_value["AUDIT_OUTCOME_"+wireEnum(v.Outcome)]),
		ErrorReason: wireReason(v.ErrorReason), Reason: v.Reason, RequestId: v.RequestID, Resource: v.Resource,
		WireProtocol: pb.WireProtocol(pb.WireProtocol_value["WIRE_PROTOCOL_"+wireEnum(v.WireProtocol)]),
	}
}

func rpcResponse(op auth.Operation, value any) (proto.Message, error) {
	var w wireNumbers
	msg, err := w.response(op, value)
	if w.err != nil {
		return nil, w.err
	}
	return msg, err
}

func (w *wireNumbers) response(op auth.Operation, value any) (proto.Message, error) {
	switch v := value.(type) {
	case Health:
		return &pb.GetHealthResponse{Live: v.Live, Ready: v.Ready, CheckedAt: wireTime(v.CheckedAt)}, nil
	case principalInfo:
		return &pb.GetPrincipalResponse{
			Principal: v.Principal, Roles: []pb.Role{wireRole(v.Roles[0])},
			KeyId: v.KeyID, AuthScheme: wireScheme(v.AuthScheme), Audience: v.Audience,
		}, nil
	case entries[CountryStatus]:
		return &pb.GetStatusResponse{Items: wireList(v.Items, w.wireCountry)}, nil
	case Run:
		if op == auth.OpStartRun {
			return &pb.StartRunResponse{Run: w.wireRun(&v)}, nil
		}
		return &pb.GetRunResponse{Run: w.wireRun(&v)}, nil
	case PrefixPage:
		return &pb.ListPrefixesResponse{Items: wireList(v.Items, wirePrefix), RunId: v.RunID, NextCursor: v.NextCursor}, nil
	case entries[Target]:
		return &pb.ListTargetsResponse{Items: wireList(v.Items, w.wireDestination)}, nil
	case Target:
		return &pb.GetTargetResponse{Target: w.wireDestination(v)}, nil
	case entries[BreakerBaseline]:
		return &pb.ListBreakerBaselinesResponse{Items: wireList(v.Items, w.wireBaseline)}, nil
	case BreakerBaseline:
		return &pb.GetBreakerBaselineResponse{Baseline: w.wireBaseline(v)}, nil
	default:
		return registryResponse(op, value)
	}
}

func registryResponse(op auth.Operation, value any) (proto.Message, error) {
	switch v := value.(type) {
	case page[BreakerOverride]:
		return &pb.ListBreakerRequestsResponse{Items: wireList(v.Items, wireOverride), NextCursor: v.NextCursor}, nil
	case page[auth.KeyRecord]:
		return &pb.ListKeysResponse{Items: wireList(v.Items, wireKey), NextCursor: v.NextCursor}, nil
	case page[auth.AuditRecord]:
		return &pb.ListAuditRecordsResponse{Items: wireList(v.Items, wireAudit), NextCursor: v.NextCursor}, nil
	case BreakerOverride:
		switch op {
		case auth.OpRequestBreakerOverride:
			return &pb.RequestBreakerOverrideResponse{Override: wireOverride(v)}, nil
		case auth.OpApproveBreakerOverride:
			return &pb.ApproveBreakerOverrideResponse{Override: wireOverride(v)}, nil
		case auth.OpRejectBreakerOverride:
			return &pb.RejectBreakerOverrideResponse{Override: wireOverride(v)}, nil
		default:
			return &pb.GetBreakerOverrideResponse{Override: wireOverride(v)}, nil
		}
	case auth.KeyRecord:
		switch op {
		case auth.OpRequestKey:
			return &pb.RequestKeyResponse{Key: wireKey(v)}, nil
		case auth.OpApproveKey:
			return &pb.ApproveKeyResponse{Key: wireKey(v)}, nil
		case auth.OpRevokeKey:
			return &pb.RevokeKeyResponse{Key: wireKey(v)}, nil
		default:
			return &pb.GetKeyRequestResponse{Key: wireKey(v)}, nil
		}
	default:
		return nil, problem(auth.ReasonInternal)
	}
}

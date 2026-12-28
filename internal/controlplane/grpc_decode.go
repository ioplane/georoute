package controlplane

import (
	"net/url"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/ioplane/georoute/api/gen/georoute/v1"
	"github.com/ioplane/georoute/internal/controlplane/auth"
)

func rpcRequests() map[auth.Operation]func() proto.Message {
	return map[auth.Operation]func() proto.Message{
		auth.OpGetHealth:              func() proto.Message { return new(pb.GetHealthRequest) },
		auth.OpGetStatus:              func() proto.Message { return new(pb.GetStatusRequest) },
		auth.OpGetPrincipal:           func() proto.Message { return new(pb.GetPrincipalRequest) },
		auth.OpStartRun:               func() proto.Message { return new(pb.StartRunRequest) },
		auth.OpGetRun:                 func() proto.Message { return new(pb.GetRunRequest) },
		auth.OpListPrefixes:           func() proto.Message { return new(pb.ListPrefixesRequest) },
		auth.OpListBreakerBaselines:   func() proto.Message { return new(pb.ListBreakerBaselinesRequest) },
		auth.OpGetBreakerBaseline:     func() proto.Message { return new(pb.GetBreakerBaselineRequest) },
		auth.OpListBreakerRequests:    func() proto.Message { return new(pb.ListBreakerRequestsRequest) },
		auth.OpRequestBreakerOverride: func() proto.Message { return new(pb.RequestBreakerOverrideRequest) },
		auth.OpGetBreakerOverride:     func() proto.Message { return new(pb.GetBreakerOverrideRequest) },
		auth.OpApproveBreakerOverride: func() proto.Message { return new(pb.ApproveBreakerOverrideRequest) },
		auth.OpRejectBreakerOverride:  func() proto.Message { return new(pb.RejectBreakerOverrideRequest) },
		auth.OpListTargets:            func() proto.Message { return new(pb.ListTargetsRequest) },
		auth.OpGetTarget:              func() proto.Message { return new(pb.GetTargetRequest) },
		auth.OpListAuditRecords:       func() proto.Message { return new(pb.ListAuditRecordsRequest) },
		auth.OpListKeys:               func() proto.Message { return new(pb.ListKeysRequest) },
		auth.OpRequestKey:             func() proto.Message { return new(pb.RequestKeyRequest) },
		auth.OpGetKeyRequest:          func() proto.Message { return new(pb.GetKeyRequestRequest) },
		auth.OpApproveKey:             func() proto.Message { return new(pb.ApproveKeyRequest) },
		auth.OpRevokeKey:              func() proto.Message { return new(pb.RevokeKeyRequest) },
		auth.OpWatchEvents:            func() proto.Message { return new(pb.WatchEventsRequest) },
	}
}

func enumText(v interface{ String() string }) string {
	_, name, ok := strings.Cut(v.String(), "_")
	if !ok {
		return "invalid"
	}
	if strings.HasSuffix(name, "UNSPECIFIED") {
		return ""
	}
	return strings.ToLower(strings.ReplaceAll(name, "_", "-"))
}

func targetText(v pb.TargetKind) TargetKind {
	return TargetKind(strings.TrimPrefix(enumText(v), "kind-"))
}

func breakerInput(k *pb.BreakerKey) (BreakerKey, error) {
	if k == nil {
		return BreakerKey{}, invalid("key", auth.ViolationRequired)
	}
	if len(k.ProtoReflect().GetUnknown()) > 0 {
		return BreakerKey{}, invalid("key", auth.ViolationUnknown)
	}
	b := BreakerKey{
		k.GetCountry(), targetText(k.GetTarget()), k.GetInstance(),
		strings.TrimPrefix(enumText(k.GetFamily()), "family-"), strings.TrimPrefix(enumText(k.GetPolicy()), "group-"),
	}
	return b, validateBreakerKey(b)
}

func decodeRPC(op auth.Operation, b []byte) (Input, error) {
	makeRequest, ok := rpcRequests()[op]
	if !ok {
		return Input{}, problem(auth.ReasonNotFound)
	}
	msg := makeRequest()
	if err := proto.Unmarshal(b, msg); err != nil {
		return Input{}, invalid("body", auth.ViolationInvalidFormat)
	}
	if len(msg.ProtoReflect().GetUnknown()) != 0 {
		return Input{}, invalid("body", auth.ViolationUnknown)
	}
	var in Input
	policy, known := auth.PolicyFor(op)
	if !known {
		return Input{}, problem(auth.ReasonNotFound)
	}
	if policy.Mutation() {
		err := in.mutationRPC(op, msg)
		return in, err
	}
	err := in.readRPC(op, msg)
	return in, err
}

func (in *Input) mutationRPC(op auth.Operation, msg proto.Message) error {
	switch r := msg.(type) {
	case *pb.StartRunRequest:
		in.Run = RunRequest{r.GetCountry(), targetText(r.GetTarget()), r.GetReason(), r.GetDryRun()}
		if !validCountry(in.Run.Country) {
			return countryError("country", in.Run.Country)
		}
		if !validTarget(in.Run.Target) {
			return fieldError("target", string(in.Run.Target), auth.ViolationInvalidValue)
		}
		in.Reason = in.Run.Reason
	case *pb.RequestBreakerOverrideRequest:
		k, err := breakerInput(r.GetKey())
		if err != nil {
			return err
		}
		in.Override = OverrideRequest{k, r.GetCandidateSha256(), r.GetReason()}
		if !digestPattern.MatchString(in.Override.CandidateSHA256) {
			return fieldError("candidate_sha256", in.Override.CandidateSHA256, auth.ViolationInvalidFormat)
		}
		in.Reason = r.GetReason()
	case *pb.RequestKeyRequest:
		scheme := auth.AuthScheme(strings.TrimPrefix(enumText(r.GetAuthScheme()), "scheme-"))
		if scheme == "" {
			scheme = auth.AuthSchemeEd25519
		}
		in.Key = KeyRequest{r.GetSubject(), auth.Role(enumText(r.GetRole())), r.GetPublicKey(), r.GetReason(), scheme}
		if err := in.validateKey(r.GetPublicKey() != ""); err != nil {
			return err
		}
	case *pb.RevokeKeyRequest:
		if err := in.path(op, []string{r.GetKeyId()}); err != nil {
			return err
		}
		in.Reason = r.GetReason()
	case interface {
		GetRequestId() string
		GetReason() string
	}:
		if err := in.path(op, []string{r.GetRequestId()}); err != nil {
			return err
		}
		in.Reason = r.GetReason()
	default:
		return problem(auth.ReasonInternal)
	}
	return validateReason(in.Reason)
}

func (in *Input) readRPC(op auth.Operation, msg proto.Message) error {
	switch r := msg.(type) {
	case *pb.GetStatusRequest:
		in.Country = r.GetCountry()
	case *pb.GetRunRequest:
		return in.path(op, []string{r.GetRunId()})
	case interface{ GetRequestId() string }:
		return in.path(op, []string{r.GetRequestId()})
	case *pb.GetTargetRequest:
		in.Target = targetText(r.GetTarget())
		if !validTarget(in.Target) {
			return fieldError("target", string(in.Target), auth.ViolationInvalidValue)
		}
	case *pb.ListBreakerBaselinesRequest:
		in.Country, in.Target = r.GetCountry(), targetText(r.GetTarget())
	case *pb.GetBreakerBaselineRequest:
		key, err := breakerInput(r.GetKey())
		in.Baseline = key
		return err
	case *pb.WatchEventsRequest:
		return in.watchFilters(r)
	case interface {
		GetLimit() uint32
		GetCursor() string
	}:
		return in.pageRPC(op, r)
	}
	return in.filters(op)
}

func (in *Input) pageRPC(op auth.Operation, msg interface {
	GetLimit() uint32
	GetCursor() string
},
) error {
	maximum := auth.MaxAuditLimit
	if op == auth.OpListKeys || op == auth.OpListBreakerRequests {
		maximum = auth.MaxKeysLimit
	}
	if uint64(msg.GetLimit()) > uint64(maximum) {
		return invalid("limit", auth.ViolationOutOfRange)
	}
	in.Limit, in.Cursor = int(msg.GetLimit()), msg.GetCursor()
	if in.Limit == 0 {
		in.Limit = auth.DefaultAuditLimit
	}
	switch r := msg.(type) {
	case *pb.ListPrefixesRequest:
		in.Country = r.GetCountry()
		in.Prefixes = PrefixQuery{
			in.Country, strings.TrimPrefix(enumText(r.GetFamily()), "family-"),
			strings.TrimPrefix(enumText(r.GetPolicy()), "group-"), in.Cursor, in.Limit,
		}
	case *pb.ListBreakerRequestsRequest:
		in.Country, in.State = r.GetCountry(), strings.TrimPrefix(enumText(r.GetState()), "state-")
	case *pb.ListAuditRecordsRequest:
		q := url.Values{"actor": {r.GetActor()}, "action": {r.GetAction()}}
		for field, ts := range map[string]*timestamppb.Timestamp{"since": r.GetSince(), "until": r.GetUntil()} {
			if ts == nil {
				continue
			}
			if !ts.IsValid() || ts.GetNanos() != 0 || len(ts.ProtoReflect().GetUnknown()) != 0 {
				return invalid(field, auth.ViolationInvalidFormat)
			}
			q.Set(field, ts.AsTime().Format(time.RFC3339))
		}
		if err := in.auditFilters(q); err != nil {
			return err
		}
	}
	return in.filters(op)
}

func (in *Input) watchFilters(r *pb.WatchEventsRequest) error {
	in.Events.Country = r.GetCountry()
	if r.GetCountry() != "" && !validCountry(r.GetCountry()) {
		return countryError("country", r.GetCountry())
	}
	for _, v := range r.GetTypes() {
		if v < pb.EventType_EVENT_TYPE_CYCLE || v > pb.EventType_EVENT_TYPE_KEY {
			return invalid("types", auth.ViolationInvalidValue)
		}
		name := strings.TrimPrefix(enumText(v), "type-")
		if slices.Contains(in.Events.Types, name) {
			return invalid("types", auth.ViolationDuplicate)
		}
		in.Events.Types = append(in.Events.Types, name)
	}
	return nil
}

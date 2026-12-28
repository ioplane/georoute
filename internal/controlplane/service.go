package controlplane

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ioplane/georoute/internal/controlplane/auth"
)

// Service applies authentication and durable mutation policy to both transports.
type Service struct {
	events    *EventBroker
	verifier  auth.Authenticator
	ops       Operations
	hooks     Hooks
	limits    limiter
	overrides overrideStore
}

// NewService restores pending approvals before accepting requests.
func NewService(ctx context.Context, a auth.Authenticator, ops Operations, dir string, h Hooks) (*Service, error) {
	if a.Store == nil || a.Audience == "" || ops == nil || dir == "" {
		return nil, problem(auth.ReasonUnavailable)
	}
	if a.Clock == nil {
		a.Clock = time.Now
	}
	s := &Service{verifier: a, ops: ops, hooks: h, limits: limiter{byPrincipal: make(map[string]bucket)}}
	s.events = new(EventBroker)
	if provider, ok := ops.(interface{ Broker() *EventBroker }); ok {
		s.events = provider.Broker()
	}
	s.overrides.events = s.events
	if err := s.restore(ctx, dir); err != nil {
		return nil, operationError(err)
	}
	a.Store.OnRevoke(s.events.revoke)
	return s, nil
}

func problem(reason auth.ErrorReason) *auth.Error {
	return &auth.Error{Reason: reason, Detail: string(reason)}
}

func failure(err error) *auth.Error {
	if errors.Is(err, context.DeadlineExceeded) {
		return problem(auth.ReasonDeadlineExceeded)
	}
	if e, ok := errors.AsType[*auth.Error](err); ok {
		return e
	}
	return problem(auth.ReasonInternal)
}

// Input contains only typed values decoded by the transport.
type Input struct {
	Events   EventFilter
	Override OverrideRequest
	Baseline BreakerKey
	Key      KeyRequest
	Run      RunRequest
	Cursor   string
	Target   TargetKind
	Reason   string
	ID       string
	State    string
	Country  string
	Audit    auth.AuditQuery
	Prefixes PrefixQuery
	Limit    int
}

type (
	// Decode validates transport inputs.
	Decode func() (Input, error)
	// Encode serializes the response for durable replay.
	Encode func(any, error) (auth.StoredResponse, error)
)

// Execute reserves the mutation before any object lookup. Each transport owns its replay bytes.
func (s *Service) Execute(ctx context.Context, r auth.AuthRequest, decode Decode,
	encode Encode,
) (auth.StoredResponse, error) {
	actor, err := s.verifier.VerifyAndAuthorizeRole(r)
	if err != nil {
		reason := failure(err).Reason
		if (reason == auth.ReasonAuthenticationFailed || reason == auth.ReasonNonceReused) && s.hooks.OnAuthFailure != nil {
			s.hooks.OnAuthFailure(string(reason))
		}
		return encode(nil, err)
	}
	if !s.limits.allow(actor.Principal.ID, s.verifier.Clock()) {
		return encode(nil, problem(auth.ReasonResourceExhausted))
	}
	in, err := decode()
	if err != nil {
		return encode(nil, err)
	}
	policy, known := auth.PolicyFor(r.Operation)
	if !known {
		return encode(nil, problem(auth.ReasonPermissionDenied))
	}
	if !policy.Mutation() {
		return encode(s.read(ctx, r.Operation, in, actor.Principal))
	}
	store := s.verifier.Store
	prior, err := store.BeginIdempotency(actor.Scope, actor.Binding)
	if err != nil {
		return encode(nil, err)
	}
	if prior != nil {
		return *prior, nil
	}
	value, err := s.mutate(ctx, r, in, actor.Principal, policy)
	response, err := encode(value, err)
	if err != nil {
		return auth.StoredResponse{}, err
	}
	if err = store.CompleteIdempotency(actor.Scope, actor.Binding, response); err != nil {
		return encode(nil, err)
	}
	return response, nil
}

func (s *Service) mutate(ctx context.Context, r auth.AuthRequest, in Input, p auth.Principal,
	policy auth.Policy,
) (any, error) {
	rec := auth.AuditRecord{
		Actor: p.ID, KeyID: p.KeyID, Operation: r.Operation, Action: policy.Action,
		Reason: in.Reason, WireProtocol: r.WireProtocol, RequestID: r.RequestID, Outcome: auth.AuditStarted, Resource: in.ID,
	}
	store := s.verifier.Store
	if policy.SoD {
		requester, err := s.requester(r.Operation, in.ID)
		if err != nil {
			return nil, operationError(err)
		}
		if err = auth.Authorize(p, r.Operation, requester); err != nil {
			rec.Outcome, rec.ErrorReason = auth.AuditDenied, failure(err).Reason
			if auditErr := store.AppendAudit(rec); auditErr != nil {
				return nil, operationError(auditErr)
			}
			return nil, operationError(err)
		}
	}
	if err := store.AppendAudit(rec); err != nil {
		return nil, operationError(err)
	}
	value, err := s.apply(ctx, r.Operation, in, p.ID)
	if k, ok := value.(auth.KeyRecord); ok && err == nil && k.State == auth.KeyStateActive {
		s.events.Publish(Event{Type: EventTypeKey, Key: &KeyEvent{k.KeyID, k.State}})
	}
	rec.Outcome = auth.AuditSucceeded
	if err != nil {
		rec.Outcome, rec.ErrorReason = auth.AuditFailed, failure(err).Reason
	}
	if auditErr := store.AppendAudit(rec); auditErr != nil {
		return nil, operationError(auditErr)
	}
	return value, err
}

func (s *Service) requester(op auth.Operation, id string) (string, error) {
	if op == auth.OpApproveKey {
		k, err := s.verifier.Store.GetKeyRequest(id)
		return k.RequestedBy, operationError(err)
	}
	o, err := s.overrides.get(id)
	return o.RequestedBy, err
}

func (s *Service) apply(ctx context.Context, op auth.Operation, in Input, id string) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, operationError(err)
	}
	store := s.verifier.Store
	switch op {
	case auth.OpStartRun:
		return operationResult(s.ops.StartRun(ctx, in.Run))
	case auth.OpRequestBreakerOverride:
		return s.requestOverride(ctx, in.Override, id)
	case auth.OpApproveBreakerOverride, auth.OpRejectBreakerOverride:
		return s.decide(ctx, in.ID, id, in.Reason, op == auth.OpApproveBreakerOverride)
	case auth.OpRequestKey:
		k := in.Key
		return operationResult(store.RequestKey(id, auth.KeyRequest{
			Subject: k.Subject, Role: k.Role, PublicKey: k.PublicKey,
			AuthScheme: k.AuthScheme,
		}))
	case auth.OpApproveKey:
		return operationResult(store.ApproveKey(in.ID, id))
	case auth.OpRevokeKey:
		if err := store.RevokeKey(in.ID); err != nil {
			return nil, operationError(err)
		}
		return operationResult(store.KeyByID(in.ID))
	default:
		return nil, problem(auth.ReasonNotFound)
	}
}

type page[T any] struct {
	NextCursor string `json:"next_cursor"`
	Items      []T    `json:"items"`
}

type entries[T any] struct {
	Items []T `json:"items"`
}
type principalInfo struct {
	Principal  string          `json:"principal"`
	KeyID      string          `json:"key_id"`
	AuthScheme auth.AuthScheme `json:"auth_scheme"`
	Audience   string          `json:"audience"`
	Roles      []auth.Role     `json:"roles"`
}

func collection[T any](items []T, err error) (any, error) {
	return entries[T]{items}, err
}

func (s *Service) read(ctx context.Context, op auth.Operation, in Input, p auth.Principal) (any, error) {
	switch op {
	case auth.OpWatchEvents:
		return s.events.open(ctx, in.Events, p, s.verifier.Store)
	case auth.OpGetHealth:
		return operationResult(s.ops.Health(ctx))
	case auth.OpGetPrincipal:
		return principalInfo{p.ID, p.KeyID, p.AuthScheme, s.verifier.Audience, []auth.Role{p.Role}}, nil
	case auth.OpGetStatus:
		return collection(s.ops.Status(ctx, in.Country))
	case auth.OpGetRun:
		return operationResult(s.ops.Run(ctx, in.ID))
	case auth.OpListPrefixes:
		return operationResult(s.ops.Prefixes(ctx, in.Prefixes))
	case auth.OpListBreakerBaselines:
		return collection(s.ops.BreakerBaselines(ctx, BreakerFilter{in.Country, in.Target}))
	case auth.OpGetBreakerBaseline:
		return operationResult(s.ops.BreakerBaseline(ctx, in.Baseline))
	case auth.OpListTargets:
		return collection(s.ops.Targets(ctx))
	case auth.OpGetTarget:
		return operationResult(s.ops.Target(ctx, in.Target))
	default:
		return s.registry(op, in)
	}
}

func (s *Service) registry(op auth.Operation, in Input) (any, error) {
	store := s.verifier.Store
	switch op {
	case auth.OpGetBreakerOverride:
		return s.overrides.get(in.ID)
	case auth.OpListBreakerRequests:
		return s.overrides.list(in)
	case auth.OpGetKeyRequest:
		return operationResult(store.GetKeyRequest(in.ID))
	case auth.OpListKeys:
		v, err := store.ListKeys(in.Limit, in.Cursor)
		return page[auth.KeyRecord]{Items: v.Items, NextCursor: v.NextCursor}, operationError(err)
	case auth.OpListAuditRecords:
		v, err := store.ListAuditRecords(in.Audit)
		return page[auth.AuditRecord]{Items: v.Items, NextCursor: v.NextCursor}, operationError(err)
	default:
		return nil, problem(auth.ReasonNotFound)
	}
}

func operationResult[T any](value T, err error) (any, error) {
	return value, operationError(err)
}

func operationError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("control operation: %w", err)
}

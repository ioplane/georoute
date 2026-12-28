package auth

import (
	"errors"
	"time"
)

// Authenticator supplies server-owned values for both transports.
type Authenticator struct {
	Store    *Store
	Clock    func() time.Time
	Audience string
}

// AuthRequest carries the routed method, exact transport target and original payload.
// The adapter derives Operation and SignedOperation from the same route.
//
//nolint:revive // Retain the transport adapter contract.
type AuthRequest struct {
	Headers            map[string][]string
	WireProtocol       WireProtocol
	Operation          Operation
	SignedOperation    string
	RequesterPrincipal string
	RequestID          string
	Body               []byte
}

// AuthResult binds later idempotency checks to authenticated values.
//
//nolint:revive // Retain the transport adapter contract.
type AuthResult struct {
	Principal Principal
	Scope     IdempotencyScope
	Binding   Binding
}

// VerifyAndAuthorize consumes a nonce only after successful verification.
func (a Authenticator) VerifyAndAuthorize(req AuthRequest) (AuthResult, error) {
	return a.verifyRequest(req, false)
}

// VerifyAndAuthorizeRole defers object authorization until after idempotency replay.
func (a Authenticator) VerifyAndAuthorizeRole(req AuthRequest) (AuthResult, error) {
	return a.verifyRequest(req, true)
}

func (a Authenticator) verifyRequest(req AuthRequest, roleOnly bool) (AuthResult, error) {
	if len(req.Body) > MaxBodyBytes {
		return AuthResult{}, failure(ReasonPayloadTooLarge)
	}
	if !req.WireProtocol.IsRemote() {
		return AuthResult{}, failure(ReasonInvalidArgument)
	}
	p, ok := PolicyFor(req.Operation)
	if !ok {
		return AuthResult{}, failure(ReasonPermissionDenied)
	}
	if roleOnly && p.Mutation() {
		if err := requireIdentity(req); err != nil {
			return AuthResult{}, err
		}
	}
	h, err := ParseHeaders(req.Headers, p.Mutation())
	if err != nil {
		return AuthResult{}, err
	}
	s := a.Store
	if s == nil || a.Audience == "" {
		return AuthResult{}, failure(ReasonUnavailable)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return AuthResult{}, failure(ReasonUnavailable)
	}
	clock := a.Clock
	if clock == nil {
		clock = s.options.Clock
	}
	now := clock().UTC()
	if delta := now.Sub(h.Timestamp); delta < -ClockSkewWindow || delta > ClockSkewWindow {
		return AuthResult{}, failure(ReasonAuthenticationFailed)
	}

	return a.check(req, h, p, now, roleOnly)
}

func requireIdentity(req AuthRequest) error {
	fields, err := collectHeaders(req.Headers)
	if err != nil {
		return err
	}
	for _, field := range []string{"key-id", "signature", "auth-scheme", "timestamp", "nonce"} {
		if fields[headerPrefix+field] == "" {
			return failure(ReasonAuthenticationFailed)
		}
	}
	return nil
}

func (a Authenticator) check(req AuthRequest, h ParsedHeaders, p Policy,
	now time.Time, roleOnly bool,
) (AuthResult, error) {
	s := a.Store
	key, ok := s.active(h.KeyID)
	if !ok || key.AuthScheme != h.AuthScheme || req.SignedOperation == "" {
		return AuthResult{}, failure(ReasonAuthenticationFailed)
	}
	digest := BodyDigestHex(req.Body)
	canonical, err := BuildCanonicalRequest(CanonicalRequest{
		Audience: a.Audience, AuthScheme: key.AuthScheme, BodySHA256: digest,
		IdempotencyKey: h.IdempotencyKey, KeyID: key.KeyID, Nonce: h.Nonce,
		Operation: req.SignedOperation, Principal: key.Principal, Timestamp: h.Timestamp.Format(timeLayout),
	})
	if err != nil || !s.verify(key, h, canonical) {
		return AuthResult{}, failure(ReasonAuthenticationFailed)
	}
	if err = s.registerNonce(key.KeyID, key.Principal, h.Nonce, now); err != nil {
		return AuthResult{}, err
	}
	actor := Principal{ID: key.Principal, Role: key.Role, KeyID: key.KeyID, AuthScheme: key.AuthScheme}
	if err = authorize(actor, req.Operation, req.RequesterPrincipal, roleOnly); err != nil {
		return AuthResult{}, s.denied(req, actor, p, now, err)
	}

	return AuthResult{
		Principal: actor,
		Scope: IdempotencyScope{
			PrincipalID: actor.ID, Audience: a.Audience, Operation: req.Operation, IdempotencyKey: h.IdempotencyKey,
		},
		Binding: Binding{BodySHA256: digest, SignedOperation: req.SignedOperation, WireProtocol: req.WireProtocol},
	}, nil
}

func (s *Store) verify(k KeyRecord, h ParsedHeaders, data []byte) bool {
	switch k.AuthScheme {
	case AuthSchemeEd25519:
		pub, err := ParseEd25519PublicKey(k.PublicKey)

		return err == nil && VerifyEd25519(pub, data, h.Signature)
	case AuthSchemeHKDFHMACSHA256:
		ok, err := VerifyHKDFHMAC(s.secrets[k.KeyID], h.Salt, data, h.Signature)

		return err == nil && ok
	default:
		return false
	}
}

func (s *Store) denied(req AuthRequest, actor Principal, p Policy, now time.Time, denial error) error {
	var problem *Error
	if !errors.As(denial, &problem) {
		return failure(ReasonInternal)
	}
	err := s.appendAudit(AuditRecord{
		Actor: actor.ID, KeyID: actor.KeyID, Action: p.Action, Operation: req.Operation,
		RecordedAt: now, WireProtocol: req.WireProtocol, RequestID: req.RequestID,
		Outcome: AuditDenied, ErrorReason: problem.Reason,
	})
	if err != nil {
		return err
	}

	return denial
}

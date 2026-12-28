package auth

import (
	"bytes"
	"crypto/sha256"
	"encoding/json/v2"
	"time"
)

// IdempotencyScope identifies a mutation across transports.
type IdempotencyScope struct {
	PrincipalID    string    `json:"principal_id"`
	Audience       string    `json:"audience"`
	Operation      Operation `json:"operation"`
	IdempotencyKey string    `json:"idempotency_key"`
}

// Binding identifies the original request representation.
type Binding struct {
	BodySHA256      string       `json:"body_sha256"`
	SignedOperation string       `json:"signed_operation"`
	WireProtocol    WireProtocol `json:"wire_protocol"`
}

// StoredResponse holds the original transport status and encoded response.
type StoredResponse struct {
	ContentType string `json:"content_type,omitempty"`
	Location    string `json:"location,omitempty"`
	Body        []byte `json:"body"`
	Status      int    `json:"status"`
}

// mutation records the durable execution state.
type mutation struct {
	CompletedAt time.Time        `json:"completed_at,omitzero"`
	Response    *StoredResponse  `json:"response,omitempty"`
	Scope       IdempotencyScope `json:"scope"`
	Binding     Binding          `json:"binding"`
	State       string           `json:"state"`
}

const (
	inProgress     = "in_progress"
	complete       = "complete"
	outcomeUnknown = "outcome_unknown"
)

func (scope IdempotencyScope) index(binding Binding) (string, error) {
	p, ok := PolicyFor(scope.Operation)
	if !ok || !p.Mutation() || !validPrincipal(scope.PrincipalID) || !validUUID(scope.IdempotencyKey) ||
		scope.Audience == "" || !binding.WireProtocol.IsRemote() || binding.SignedOperation == "" ||
		!lowerHex(binding.BodySHA256, sha256.Size) {
		return "", failure(ReasonInvalidArgument)
	}
	raw, err := json.Marshal(scope)
	if err != nil {
		return "", failure(ReasonInvalidArgument)
	}

	return BodyDigestHex(raw), nil
}

func (s *Store) restoreMutations() bool {
	if len(s.state.Mutations) > MaxIdempotencyRecords {
		return false
	}
	for index, m := range s.state.Mutations {
		id, err := m.Scope.index(m.Binding)
		if err != nil || index != id {
			return false
		}
		switch m.State {
		case complete:
			if m.Response == nil || m.CompletedAt.IsZero() {
				return false
			}
		case inProgress, outcomeUnknown:
			if m.Response != nil || !m.CompletedAt.IsZero() {
				return false
			}
			m.State = outcomeUnknown
			s.state.Mutations[index] = m
		default:
			return false
		}
	}

	return true
}

func (m mutation) retry(binding Binding) (*StoredResponse, error) {
	if m.Binding != binding {
		return nil, failure(ReasonIdempotencyKeyReused)
	}
	switch m.State {
	case complete:
		resp := *m.Response
		resp.Body = bytes.Clone(resp.Body)

		return &resp, nil
	case inProgress:
		return nil, failure(ReasonIdempotencyInProgress)
	default:
		return nil, failure(ReasonOutcomeUnknown)
	}
}

// BeginIdempotency returns (nil, nil) only for the caller that must execute the mutation.
func (s *Store) BeginIdempotency(scope IdempotencyScope, binding Binding) (*StoredResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return nil, failure(ReasonUnavailable)
	}
	id, err := scope.index(binding)
	if err != nil {
		return nil, err
	}
	now := s.options.Clock()
	used := 0
	for k, m := range s.state.Mutations {
		if m.State == complete && now.Sub(m.CompletedAt) >= MinIdempotencyTTL {
			delete(s.state.Mutations, k)
		} else if m.Scope.PrincipalID == scope.PrincipalID {
			used++
		}
	}
	if m, ok := s.state.Mutations[id]; ok {
		return m.retry(binding)
	}
	if len(s.state.Mutations) >= MaxIdempotencyRecords {
		return nil, failure(ReasonUnavailable)
	}
	if used >= MaxIdempotencyRecords/PerPrincipalQuotaDivisor {
		return nil, failure(ReasonResourceExhausted)
	}
	s.state.Mutations[id] = mutation{Scope: scope, Binding: binding, State: inProgress}

	return nil, s.save()
}

// CompleteIdempotency commits the response before the caller sends it.
func (s *Store) CompleteIdempotency(scope IdempotencyScope, binding Binding, response StoredResponse) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return failure(ReasonUnavailable)
	}
	id, err := scope.index(binding)
	if err != nil {
		return err
	}
	m, ok := s.state.Mutations[id]
	if !ok {
		return failure(ReasonNotFound)
	}
	if m.Binding != binding {
		return failure(ReasonIdempotencyKeyReused)
	}
	if m.State != inProgress {
		return failure(ReasonRequestNotPending)
	}
	response.Body = bytes.Clone(response.Body)
	m.State, m.CompletedAt, m.Response = complete, s.options.Clock().UTC(), &response
	s.state.Mutations[id] = m

	return s.save()
}

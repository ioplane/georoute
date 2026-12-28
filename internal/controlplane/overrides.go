package controlplane

import (
	"context"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ioplane/georoute/internal/controlplane/auth"
	"github.com/ioplane/georoute/internal/fsio"
)

const (
	pending     = "pending"
	approved    = "approved"
	expired     = "expired"
	rejected    = "rejected"
	consumed    = "consumed"
	overrideTTL = 15 * time.Minute
	retention   = 24 * time.Hour
	maxState    = 128 << 20
)

type overrideStore struct {
	events  *EventBroker
	clock   func() time.Time
	entries map[string]BreakerOverride
	path    string
	mu      sync.Mutex
	failed  bool
}

func (s *Service) restore(ctx context.Context, dir string) error {
	o := &s.overrides
	o.path = filepath.Join(dir, "overrides.json")
	o.clock = s.verifier.Clock
	o.entries = map[string]BreakerOverride{}
	b, err := fsio.ReadRegularBounded(o.path, maxState, true)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || json.Unmarshal(b, &o.entries, json.RejectUnknownMembers(true)) != nil || o.entries == nil {
		return problem(auth.ReasonUnavailable)
	}
	for id, v := range o.entries {
		if !validOverride(id, v) {
			return problem(auth.ReasonUnavailable)
		}
		if v.State == approved && o.clock().Before(v.ExpiresAt) {
			if v.DecidedBy == v.RequestedBy || !namePattern.MatchString(v.DecidedBy) {
				return problem(auth.ReasonUnavailable)
			}
			if err = s.grant(ctx, v); err != nil {
				return err
			}
		}
	}
	return nil
}

func validOverride(id string, v BreakerOverride) bool {
	return uuidPattern.MatchString(id) && id == v.RequestID && validateBreakerKey(v.Key) == nil &&
		digestPattern.MatchString(v.CandidateSHA256) && v.ExpiresAt.Equal(v.RequestedAt.Add(overrideTTL)) &&
		validState(v.State) && namePattern.MatchString(v.RequestedBy) && validReason(v.RequestReason)
}

func (o *overrideStore) save(v BreakerOverride) error {
	if o.failed {
		return problem(auth.ReasonUnavailable)
	}
	o.entries[v.RequestID] = v
	for id, item := range o.entries {
		if o.clock().After(item.ExpiresAt.Add(retention)) {
			delete(o.entries, id)
		}
	}
	b, err := json.Marshal(o.entries)
	if err != nil || len(b) > maxState || fsio.AtomicWriteMode(o.path, b, 0o600) != nil {
		o.failed = true
		return problem(auth.ReasonUnavailable)
	}
	if o.events != nil {
		o.events.Publish(Event{
			Type: EventTypeBreaker, Country: v.Key.Country,
			Breaker: &BreakerEvent{Key: v.Key, OverrideRequestID: v.RequestID, OverrideState: v.State},
		})
	}
	return nil
}

func (o *overrideStore) current(v BreakerOverride) BreakerOverride {
	if (v.State == pending || v.State == approved) && !o.clock().Before(v.ExpiresAt) {
		v.State = expired
	}
	return v
}

func (o *overrideStore) get(id string) (BreakerOverride, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.failed {
		return BreakerOverride{}, problem(auth.ReasonUnavailable)
	}
	v, ok := o.entries[id]
	if !ok {
		return v, problem(auth.ReasonNotFound)
	}
	return o.current(v), nil
}

func (o *overrideStore) list(in Input) (page[BreakerOverride], error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out page[BreakerOverride]
	if o.failed {
		return out, problem(auth.ReasonUnavailable)
	}
	for _, v := range o.entries {
		v = o.current(v)
		if (in.Country == "" || v.Key.Country == in.Country) && (in.State == "" || in.State == v.State) {
			out.Items = append(out.Items, v)
		}
	}
	slices.SortFunc(out.Items, func(a, b BreakerOverride) int {
		if c := b.RequestedAt.Compare(a.RequestedAt); c != 0 {
			return c
		}
		return strings.Compare(b.RequestID, a.RequestID)
	})
	return paginate(out, in)
}

func paginate(out page[BreakerOverride], in Input) (page[BreakerOverride], error) {
	if in.Limit == 0 {
		in.Limit = auth.DefaultKeysLimit
	}
	if in.Limit < 1 || in.Limit > auth.MaxKeysLimit {
		return page[BreakerOverride]{}, problem(auth.ReasonInvalidArgument)
	}
	token := func(v BreakerOverride) string {
		return auth.BodyDigestHex([]byte(in.Country + ":" + in.State + ":" + v.RequestID))
	}
	if in.Cursor != "" {
		i := slices.IndexFunc(out.Items, func(v BreakerOverride) bool { return token(v) == in.Cursor })
		if i < 0 {
			return page[BreakerOverride]{}, problem(auth.ReasonCursorInvalid)
		}
		out.Items = out.Items[i+1:]
	}
	if len(out.Items) > in.Limit {
		out.NextCursor = token(out.Items[in.Limit-1])
		out.Items = out.Items[:in.Limit]
	}
	return out, nil
}

func (s *Service) candidate(ctx context.Context, key BreakerKey, digest string) error {
	base, err := s.ops.BreakerBaseline(ctx, key)
	if err != nil {
		return operationError(err)
	}
	d := base.LastDecision
	if d == nil || d.CandidateSHA256 != digest {
		return problem(auth.ReasonCandidateMismatch)
	}
	switch d.Reason {
	case "corrupt_baseline", "family_mismatch", "empty_next":
		return problem(auth.ReasonOverrideForbidden)
	}
	if d.Allowed {
		return problem(auth.ReasonOverrideForbidden)
	}
	return nil
}

func (s *Service) requestOverride(ctx context.Context, in OverrideRequest, id string) (BreakerOverride, error) {
	if err := s.candidate(ctx, in.Key, in.CandidateSHA256); err != nil {
		return BreakerOverride{}, err
	}
	o := &s.overrides
	o.mu.Lock()
	defer o.mu.Unlock()
	now := o.clock().UTC().Truncate(time.Second)
	v := BreakerOverride{
		RequestID: uuid.NewString(), RequestedBy: id, RequestReason: in.Reason, RequestedAt: now,
		ExpiresAt: now.Add(overrideTTL), Key: in.Key, CandidateSHA256: in.CandidateSHA256, State: pending,
	}
	return v, o.save(v)
}

func (s *Service) decide(ctx context.Context, id, actor, reason string, approve bool) (BreakerOverride, error) {
	o := &s.overrides
	v, err := o.get(id)
	if err != nil {
		return v, err
	}
	if v.State == expired {
		return v, problem(auth.ReasonRequestExpired)
	}
	if v.State != pending {
		return v, problem(auth.ReasonRequestNotPending)
	}
	if approve {
		if err = s.candidate(ctx, v.Key, v.CandidateSHA256); err != nil {
			return v, err
		}
	}
	v.DecidedAt = o.clock().UTC().Truncate(time.Second)
	v.DecidedBy, v.DecisionReason, v.State = actor, reason, rejected
	if approve {
		v.State = approved
	}
	if err = o.transition(v, pending); err != nil {
		return v, err
	}
	if approve {
		err = s.grant(ctx, v)
	}
	return v, err
}

func (o *overrideStore) transition(v BreakerOverride, from string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	prior := o.current(o.entries[v.RequestID])
	if prior.State == expired {
		return problem(auth.ReasonRequestExpired)
	}
	if prior.State != from {
		return problem(auth.ReasonRequestNotPending)
	}
	return o.save(v)
}

func (s *Service) grant(ctx context.Context, v BreakerOverride) error {
	return operationError(s.ops.GrantOverride(ctx, OverrideGrant{
		Key: v.Key, ExpiresAt: v.ExpiresAt, RequestID: v.RequestID, CandidateSHA256: v.CandidateSHA256,
		Consume: func() error {
			next := v
			next.State = consumed
			return s.overrides.transition(next, approved)
		},
	}))
}

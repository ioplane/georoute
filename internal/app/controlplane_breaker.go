package app

import (
	"context"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"

	cp "github.com/ioplane/georoute/internal/controlplane"
	"github.com/ioplane/georoute/internal/cover"
)

func controlKey(k cover.BreakerKey) cp.BreakerKey {
	return cp.BreakerKey{
		Country: k.Country, Target: cp.TargetKind(k.Target), Instance: k.Instance,
		Family: k.Family, Policy: k.Policy,
	}
}

func ratio(v *big.Rat) string {
	if v == nil {
		return ""
	}
	return v.Num().String() + "/" + v.Denom().String()
}

func (d *daemonControl) configure(f *Flags) {
	cfg := f.breakerThresholds()
	var covers targetCovers
	if IsMultiSourceMode(*f) || f.Source == SourceIPIntel {
		covers.policies = policyCovers{}
	}
	for _, slice := range covers.breakerSlices(f) {
		k := controlKey(cfg.Key)
		k.Family, k.Policy = slice.family, slice.policy
		d.bases[k] = cp.BreakerBaseline{Key: k, Thresholds: cp.BreakerThresholds{
			MaxDropRatio: ratio(cfg.MaxDropRatio), MaxChurnRatio: ratio(cfg.MaxChurnRatio),
			MaxBaselineAgeSeconds: int(cfg.MaxBaselineAge / time.Second),
		}}
	}
}

func (d *daemonControl) observe(cfg cover.BreakerThresholds, prev *cover.BreakerBaseline,
	decision *cover.BreakerDecision, dry bool,
) {
	key := controlKey(cfg.Key)
	digest := cp.BodyDigestHex([]byte(cover.RenderLines(decision.Cover)))
	d.mu.Lock()
	defer d.mu.Unlock()
	b := d.bases[key]
	b.Key = key
	if prev != nil {
		b.RecordedAt, b.AddrCount, b.CoverSHA256 = prev.RecordedAt, prev.AddrCount.String(), prev.CoverSHA256
	}
	g, ok := d.grants[key]
	if ok && !dry && !decision.Allowed && g.CandidateSHA256 == digest && time.Now().Before(g.ExpiresAt) {
		switch decision.TripReason {
		case cover.ReasonNone, cover.ReasonEmptyNext, cover.ReasonCorruptBaseline, cover.ReasonFamilyMismatch:
			// A grant cannot authorize these decisions.
		case cover.ReasonColdStart, cover.ReasonStaleBaseline, cover.ReasonDropRatioExceeded, cover.ReasonChurnRatioExceeded:
			decision.Allowed, decision.Overridden = true, true
			d.selected = append(d.selected, g)
		}
	}
	b.LastDecision = &cp.BreakerDecision{
		Allowed: decision.Allowed, Overridden: decision.Overridden,
		Reason: string(decision.TripReason), DropRatio: ratio(decision.Changes.DropRatio),
		ChurnRatio:      ratio(decision.ChurnRatio),
		CandidateSHA256: digest, DecidedAt: time.Now().UTC(),
	}
	d.bases[key] = b
	d.events.Publish(cp.Event{
		Country: key.Country, Type: cp.EventTypeBreaker,
		Breaker: &cp.BreakerEvent{Key: key, Decision: b.LastDecision},
	})
}

func (d *daemonControl) GrantOverride(_ context.Context, g cp.OverrideGrant) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.bases[g.Key]; !ok || g.Consume == nil {
		return controlError(cp.ReasonNotFound)
	}
	d.grants[g.Key] = g
	return nil
}

func (d *daemonControl) consume() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, g := range d.selected {
		if err := g.Consume(); err != nil {
			return fmt.Errorf("consume grant: %w", err)
		}
		if d.grants[g.Key].RequestID == g.RequestID {
			delete(d.grants, g.Key)
		}
	}
	d.selected = nil
	return nil
}

func (d *daemonControl) BreakerBaseline(_ context.Context, k cp.BreakerKey) (cp.BreakerBaseline, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, ok := d.bases[k]
	if !ok {
		return b, controlError(cp.ReasonNotFound)
	}
	return b, nil
}

func (d *daemonControl) BreakerBaselines(_ context.Context, q cp.BreakerFilter) ([]cp.BreakerBaseline, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var items []cp.BreakerBaseline
	for k, b := range d.bases {
		if (q.Country == "" || k.Country == q.Country) && (q.Target == "" || k.Target == q.Target) {
			items = append(items, b)
		}
	}
	slices.SortFunc(items, func(a, b cp.BreakerBaseline) int {
		return strings.Compare(a.Key.Family+a.Key.Policy, b.Key.Family+b.Key.Policy)
	})
	return items, nil
}

func (d *daemonControl) published(f *Flags, c targetCovers) error {
	now := time.Now().UTC()
	slicesOfCover := c.breakerSlices(f)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.target.LastCommitAt = now
	d.status.IPv4Prefixes, d.status.IPv6Prefixes = len(c.v4), len(c.v6)
	d.snapshot = cp.PrefixPage{RunID: d.active}
	for _, part := range slicesOfCover {
		key := controlKey(f.breakerThresholds().Key)
		key.Family, key.Policy = part.family, part.policy
		if b, ok := d.bases[key]; ok && len(part.prefixes) > 0 {
			base, err := cover.NewBreakerBaseline(cover.BreakerKey{
				Country: key.Country, Target: f.Target,
				Instance: key.Instance, Family: key.Family, Policy: key.Policy,
			}, part.prefixes, now)
			if err != nil {
				return fmt.Errorf("published baseline: %w", err)
			}
			b.RecordedAt, b.AddrCount, b.CoverSHA256 = now, base.AddrCount.String(), base.CoverSHA256
			d.bases[key] = b
		}
		if c.policies != nil && key.Policy == cover.BreakerPolicyAggregate {
			continue
		}
		for _, p := range part.prefixes {
			d.snapshot.Items = append(d.snapshot.Items, cp.Prefix{Prefix: p.String(), Family: key.Family, Policy: key.Policy})
		}
	}
	target := d.target
	d.events.Publish(cp.Event{Country: target.Country, Type: cp.EventTypeTarget, Target: &target})
	return nil
}

func (d *daemonControl) Prefixes(_ context.Context, q cp.PrefixQuery) (cp.PrefixPage, error) {
	d.mu.Lock()
	snapshot := d.snapshot
	d.mu.Unlock()
	var out cp.PrefixPage
	if q.Country != d.target.Country {
		return out, controlError(cp.ReasonNotFound)
	}
	if q.Limit == 0 {
		q.Limit = cp.DefaultAuditLimit
	}
	if q.Limit < 1 || q.Limit > cp.MaxAuditLimit {
		return out, controlError(cp.ReasonInvalidArgument)
	}
	start, err := prefixStart(q, snapshot)
	if err != nil {
		return out, err
	}
	if snapshot.RunID == "" {
		return out, controlError(cp.ReasonNotFound)
	}
	out.RunID = snapshot.RunID
	for i := start; i < len(snapshot.Items); i++ {
		p := snapshot.Items[i]
		if q.Family != "" && p.Family != q.Family || q.Policy != "" && p.Policy != q.Policy {
			continue
		}
		if len(out.Items) == q.Limit {
			index := strconv.Itoa(i)
			out.NextCursor = index + "_" + prefixToken(q, snapshot.RunID, index)
			break
		}
		out.Items = append(out.Items, p)
	}
	return out, nil
}

func prefixToken(q cp.PrefixQuery, runID, index string) string {
	return cp.BodyDigestHex([]byte(strings.Join([]string{runID, q.Country, q.Family, q.Policy, index}, ":")))
}

func prefixStart(q cp.PrefixQuery, snapshot cp.PrefixPage) (int, error) {
	if q.Cursor == "" {
		return 0, nil
	}
	i, token, ok := strings.Cut(q.Cursor, "_")
	n, err := strconv.Atoi(i)
	if !ok || err != nil || n < 1 || n >= len(snapshot.Items) || token != prefixToken(q, snapshot.RunID, i) {
		return 0, controlError(cp.ReasonCursorInvalid)
	}
	return n, nil
}

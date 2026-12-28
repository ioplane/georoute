package app

import (
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"slices"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/gobgp"
)

type policyComparison struct {
	prev, next    map[string][]netip.Prefix
	cycle, reason string
	aggregate     []netip.Prefix
}

func newPolicyComparison(f *Flags, c targetCovers) *policyComparison {
	if f.Target != TargetGoBGPFeed || f.GoBGPSchemaVersion != "2" || len(c.v4)+len(c.v6) == 0 {
		return nil
	}
	p := &policyComparison{
		prev: make(map[string][]netip.Prefix),
		next: make(map[string][]netip.Prefix),
	}
	for policy, ps := range c.policies {
		p.next[string(policy)] = ps
	}
	return p
}

func (p *policyComparison) observe(key breakerSlice, b *cover.BreakerBaseline, err error) {
	aggregate := key.policy == cover.BreakerPolicyAggregate
	switch {
	case errors.Is(err, os.ErrNotExist):
		// A previously absent family contributes nothing to either side of the union check.
		return
	case err != nil:
		p.reason = "invalid baseline"
	case b.CycleID == "":
		p.reason = "legacy baseline without cycle_id"
	case p.cycle != "" && p.cycle != b.CycleID:
		p.reason = "mixed cycle_id values"
	default:
		p.cycle = b.CycleID
		if !aggregate {
			p.prev[key.policy] = append(p.prev[key.policy], b.Prefixes...)
		} else {
			p.aggregate = append(p.aggregate, b.Prefixes...)
		}
	}
}

func (p *policyComparison) omission() string {
	if p.reason != "" {
		return p.reason
	}
	if p.cycle == "" {
		return "cold start"
	}
	var seen []netip.Prefix
	for _, ps := range p.prev {
		if err := cover.VerifyMinimalCover(ps, seen); err != nil {
			return "overlapping policy baselines"
		}
		seen = append(seen, ps...)
	}
	if !slices.Equal(cover.Aggregate(seen), p.aggregate) {
		return "policy baselines differ from aggregate"
	}
	return ""
}

func (p *policyComparison) log(logger *slog.Logger) {
	if reason := p.omission(); reason != "" {
		logger.Info("policy_churn omitted", slog.String("reason", reason))
		return
	}
	// PolicyChurn intersects the full snapshot with the family-filtered publication.
	logger.Info("policy comparison", slog.String("policy_churn", gobgp.PolicyChurn(p.prev, p.next).String()))
}

package app

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/provenance"
	"github.com/ioplane/georoute/internal/providers"
)

const (
	shardRows    = 4096
	maxShardRows = 4 * shardRows
	maxShardVRPs = 2_500_000
)

type shardMerger struct {
	store   *shardStore
	output  *shardOutput
	repeats map[provenance.DFZRoute]int
	start   netip.Addr
	last    netip.Addr
	rows    []shardRow
	opts    provenance.MergeOptions
	limit   int
	dropped int
	fresh   int
}

func (m *shardMerger) merge(ctx context.Context) error {
	if err := m.store.scan(ctx, m.accept); err != nil {
		return err
	}
	if err := m.finish(netip.Addr{}); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("finish merge: %w", err)
	}

	return m.output.flush()
}

// Cut only between distinct starts. A covering row keeps its original prefix
// for both ROV and specificity. Only the verified output is clipped.
func (m *shardMerger) accept(row shardRow) error {
	if n := len(m.rows); n > 0 && m.rows[n-1] == row {
		m.countRepeat(row)

		return nil
	}
	addr := row.addr()
	if !m.start.IsValid() {
		m.start = addr
	}
	if addr.Is4() != m.start.Is4() || (m.fresh >= m.limit && addr != m.last) {
		if err := m.finish(addr); err != nil {
			return err
		}
		m.start = addr
	}
	m.last = addr
	m.fresh++
	if binary.BigEndian.Uint16(row[idOffset:]) == vrpID {
		return m.indexVRP(row, maxShardVRPs)
	}
	if len(m.rows) >= maxShardRows {
		return fmt.Errorf("%w: excessive overlapping shard rows", providers.ErrFormat)
	}
	m.rows = append(m.rows, row)

	return nil
}

func (m *shardMerger) indexVRP(row shardRow, limit int) error {
	if m.opts.VRPs == nil {
		m.opts.VRPs = &provenance.VRPTable{}
	}
	v := provenance.VRP{
		Prefix: row.prefix(), ASN: binary.BigEndian.Uint32(row[asnOffset:]), MaxLength: row[auxOffset],
	}
	if err := m.opts.VRPs.Add(v); err != nil {
		return fmt.Errorf("index shard VRP: %w", err)
	}
	if m.opts.VRPs.Len() > limit {
		return fmt.Errorf("%w: excessive active VRP origins", providers.ErrFormat)
	}

	return nil
}

// Identical rows have the same winner. Only invalid observation multiplicity
// affects the result, and only in the shard where the repeated prefix starts.
func (m *shardMerger) countRepeat(row shardRow) {
	id := binary.BigEndian.Uint16(row[idOffset:])
	asn := binary.BigEndian.Uint32(row[asnOffset:])
	if asn == 0 || !m.opts.RejectRPKIInvalid {
		return
	}
	if id != countID && (id < firstObservationID || int(id) >= len(m.store.templates) ||
		!provenance.EffectivePolicy(m.store.templates[id], m.opts).Routable()) {
		return
	}
	if m.repeats == nil {
		m.repeats = make(map[provenance.DFZRoute]int)
	}
	m.repeats[provenance.DFZRoute{Prefix: row.prefix(), OriginASN: asn}]++
}

func (m *shardMerger) finish(next netip.Addr) error {
	if m.fresh == 0 {
		return nil
	}
	var end netip.Addr
	if next.IsValid() && next.Is4() == m.start.Is4() {
		end = next.Prev()
	}
	input := shardInput{opts: m.opts}
	for _, row := range m.rows {
		if err := input.add(row, m.store.templates); err != nil {
			return err
		}
	}
	result, err := input.resolve(m.start)
	if err != nil {
		return err
	}
	m.dropped += result.RPKIDropped
	for route, count := range m.repeats {
		if input.opts.VRPs.Validate(route.Prefix, route.OriginASN) == provenance.RPKIInvalid {
			m.dropped += count
		}
	}
	clear(m.repeats)
	if err = m.output.append(result, m.start, end); err != nil {
		return err
	}
	m.fresh = 0
	if m.opts.VRPs != nil {
		m.opts.VRPs.RetainCovering(next)
	}
	m.rows = slices.DeleteFunc(m.rows, func(row shardRow) bool {
		return !end.IsValid() || !row.prefix().Contains(next)
	})

	return nil
}

type shardInput struct {
	obs    []provenance.Observation
	counts []provenance.DFZRoute
	opts   provenance.MergeOptions
}

func (s *shardInput) add(row shardRow, templates []provenance.Observation) error {
	p := row.prefix()
	asn := binary.BigEndian.Uint32(row[asnOffset:])
	id := binary.BigEndian.Uint16(row[idOffset:])
	switch id {
	case routeID:
		s.opts.DFZAnnounced = append(s.opts.DFZAnnounced, provenance.DFZRoute{Prefix: p, OriginASN: asn})
	case blockID:
		s.opts.AdditionalExclusions = append(s.opts.AdditionalExclusions, p)
	case countID:
		s.counts = append(s.counts, provenance.DFZRoute{Prefix: p, OriginASN: asn})
	default:
		if int(id) >= len(templates) {
			return fmt.Errorf("%w: unknown observation template", providers.ErrFormat)
		}
		o := templates[id]
		o.Prefix, o.OriginASN, o.SourceBits = p, asn, row[auxOffset]
		s.obs = append(s.obs, o)
	}

	return nil
}

func (s *shardInput) resolve(start netip.Addr) (provenance.MergeResult, error) {
	result, err := provenance.Merge(s.obs, s.opts)
	if err != nil {
		return provenance.MergeResult{}, fmt.Errorf("merge shard: %w", err)
	}
	if s.opts.RejectRPKIInvalid {
		result.RPKIDropped += s.adjustDrops(start)
	}

	return result, nil
}

// Charge an invalid origin to its first shard, including foreign rows that
// cannot win but still contribute to the monolithic pre-sweep counter.
func (s *shardInput) adjustDrops(start netip.Addr) int {
	delta := 0
	for _, o := range s.obs {
		if o.Prefix.Addr().Less(start) && o.OriginASN != 0 && provenance.EffectivePolicy(o, s.opts).Routable() &&
			s.opts.VRPs.Validate(o.Prefix, o.OriginASN) == provenance.RPKIInvalid {
			delta--
		}
	}
	for _, r := range s.counts {
		if !r.Prefix.Addr().Less(start) && s.opts.VRPs.Validate(r.Prefix, r.OriginASN) == provenance.RPKIInvalid {
			delta++
		}
	}

	return delta
}

// A sink stages results privately until all runs and both families succeed.
// The empty policy is the union selected for dispatch.
type shardOutput struct {
	emit    func(provenance.Policy, netip.Prefix) error
	filter  map[provenance.Policy]bool
	pending map[provenance.Policy][]netip.Prefix
}

func (s *shardOutput) append(result provenance.MergeResult, lo, hi netip.Addr) error {
	all, policies, blocked := result.IPv4, result.ByPolicyV4, result.BlockedV4
	if lo.Is6() {
		all, policies, blocked = result.IPv6, result.ByPolicyV6, result.BlockedV6
	}
	if s.pending == nil {
		s.pending = make(map[provenance.Policy][]netip.Prefix)
	}
	if err := s.clip(provenance.PolicyBlock, blocked, lo, hi); err != nil {
		return err
	}
	var selected []netip.Prefix
	for pol, ps := range policies {
		if s.filter[pol] {
			selected = append(selected, ps...)
		}
		if err := s.clip(pol, ps, lo, hi); err != nil {
			return err
		}
	}
	if len(s.filter) != 0 {
		all = cover.Aggregate(selected)
	}

	return s.clip("", all, lo, hi)
}

func (s *shardOutput) clip(pol provenance.Policy, ps []netip.Prefix, lo, hi netip.Addr) error {
	for _, p := range ps {
		if err := s.clipPrefix(pol, p, lo, hi); err != nil {
			return err
		}
	}

	return nil
}

func (s *shardOutput) clipPrefix(pol provenance.Policy, p netip.Prefix, lo, hi netip.Addr) error {
	start, end := p.Addr(), cover.LastAddr(p)
	if end.Less(lo) || (hi.IsValid() && hi.Less(start)) {
		return nil
	}
	if !start.Less(lo) && (!hi.IsValid() || !hi.Less(end)) {
		return s.push(pol, p)
	}
	parts := provenance.ClipShard(p, lo, hi)
	if len(parts) == 0 {
		return fmt.Errorf("%w: empty shard intersection", providers.ErrFormat)
	}
	for _, clipped := range parts {
		if err := s.push(pol, clipped); err != nil {
			return err
		}
	}

	return nil
}

// Only a contiguous suffix can merge with a future sibling. Its minimal
// decomposition needs at most twice the address width, even for a full family.
func (s *shardOutput) push(pol provenance.Policy, p netip.Prefix) error {
	stack := s.pending[pol]
	if n := len(stack); n > 0 && cover.LastAddr(stack[n-1]).Next() != p.Addr() {
		if err := s.drain(pol); err != nil {
			return err
		}
		stack = stack[:0]
	}
	// Contiguous siblings may include a temporary IPv4-mapped /96.
	for len(stack) > 0 && p.Bits() > 0 {
		prev := stack[len(stack)-1]
		parent := netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked()
		if prev.Bits() != p.Bits() || !parent.Contains(prev.Addr()) {
			break
		}
		stack = stack[:len(stack)-1]
		p = parent
	}
	s.pending[pol] = append(stack, p)

	return nil
}

func (s *shardOutput) drain(pol provenance.Policy) error {
	for _, p := range s.pending[pol] {
		if err := s.emit(pol, p); err != nil {
			return fmt.Errorf("stage merged prefix: %w", err)
		}
	}

	return nil
}

func (s *shardOutput) flush() error {
	for pol := range s.pending {
		if err := s.drain(pol); err != nil {
			return err
		}
	}

	return nil
}

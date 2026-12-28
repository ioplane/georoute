package provenance

import (
	"container/heap"
	"fmt"
	"net/netip"
	"slices"
	"sort"

	"github.com/ioplane/georoute/internal/cover"
)

// Merge resolves multi-source observations into minimal disjoint IPv4/IPv6 covers
// and per-policy covers for opts.TargetCountry using an exact 128-bit sweep-line.
func Merge(observations []Observation, opts MergeOptions) (MergeResult, error) {
	targetCC, err := ValidateTargetCountry(opts.TargetCountry)
	if err != nil {
		return MergeResult{}, err
	}
	opts.TargetCountry = targetCC

	res := MergeResult{
		ByPolicyV4:     make(map[Policy][]netip.Prefix),
		ByPolicyV6:     make(map[Policy][]netip.Prefix),
		SourceCountsV4: make(map[Source]int),
		SourceCountsV6: make(map[Source]int),
	}

	v4Obs, v6Obs, dropped, err := prepareObservations(observations, opts)
	if err != nil {
		return MergeResult{}, err
	}
	res.RPKIDropped = dropped

	countSources(v4Obs, res.SourceCountsV4)
	countSources(v6Obs, res.SourceCountsV6)

	v4Excl, v6Excl, err := buildStaticExclusions(opts)
	if err != nil {
		return MergeResult{}, err
	}
	v4DFZ, v6DFZ, err := validDFZCover(opts)
	if err != nil {
		return MergeResult{}, err
	}

	res.IPv4, res.BlockedV4, err = resolveFamily(v4Obs, v4Excl, v4DFZ, true, opts, res.ByPolicyV4)
	if err != nil {
		return MergeResult{}, err
	}
	res.IPv6, res.BlockedV6, err = resolveFamily(v6Obs, v6Excl, v6DFZ, false, opts, res.ByPolicyV6)
	if err != nil {
		return MergeResult{}, err
	}

	return res, nil
}

func countSources(obs []Observation, dst map[Source]int) {
	for _, o := range obs {
		dst[o.Source]++
	}
}

func prepareObservations(
	raw []Observation,
	opts MergeOptions,
) ([]Observation, []Observation, int, error) {
	var (
		v4      []Observation
		v6      []Observation
		dropped int
	)
	for _, item := range raw {
		norm, err := item.Normalize()
		if err != nil {
			return nil, nil, 0, err
		}
		norm.wasRoutable = norm.Policy.Routable()
		norm.Policy = EffectivePolicy(norm, opts)
		if opts.RejectRPKIInvalid && opts.VRPs != nil && norm.OriginASN != 0 && norm.Policy.Routable() {
			if opts.VRPs.Validate(norm.Prefix, norm.OriginASN) == RPKIInvalid {
				dropped++

				continue
			}
		}
		if norm.Prefix.Addr().Is4() {
			v4 = append(v4, norm)
		} else {
			v6 = append(v6, norm)
		}
	}

	return v4, v6, dropped, nil
}

// EffectivePolicy returns the policy of a normalized observation before RPKI filtering.
func EffectivePolicy(o Observation, opts MergeOptions) Policy {
	if !o.Policy.Routable() || o.Source == SourceOperatorOverride {
		return o.Policy
	}
	if opts.ExcludedProviderTypes[o.Provider] {
		return PolicyBlock
	}
	if opts.AssignPolicyByProvider && o.Policy == Policy201 {
		return PolicyForProvider(o.Provider)
	}

	return o.Policy
}

func buildStaticExclusions(opts MergeOptions) ([]netip.Prefix, []netip.Prefix, error) {
	var v4, v6 []netip.Prefix
	if opts.ExcludeSpecialUse {
		spV4, spV6 := SpecialUsePrefixes(opts.ExcludeDocumentation, opts.StrictIPv6Global)
		v4 = append(v4, spV4...)
		v6 = append(v6, spV6...)
	}
	if opts.VRPs != nil && opts.RejectRPKIInvalid {
		for _, p := range opts.VRPs.AS0Disavowed() {
			if p.Addr().Is4() {
				v4 = append(v4, p)
			} else {
				v6 = append(v6, p)
			}
		}
	}
	for _, p := range opts.AdditionalExclusions {
		if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() {
			return nil, nil, fmt.Errorf("%w: noncanonical exclusion %v", ErrInvalidObservation, p)
		}
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}

	return cover.Aggregate(v4), cover.Aggregate(v6), nil
}

func validDFZCover(opts MergeOptions) ([]netip.Prefix, []netip.Prefix, error) {
	var v4, v6 []netip.Prefix
	for _, route := range opts.DFZAnnounced {
		p := route.Prefix
		if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() {
			return nil, nil, fmt.Errorf("%w: noncanonical DFZ prefix %v", ErrInvalidObservation, p)
		}
		if !opts.RequireDFZAnnounced || p.Bits() == 0 || !ValidDFZASN(route.OriginASN) {
			continue
		}
		// Validation depends on the original prefix length and each individual origin.
		if opts.RejectRPKIInvalid && opts.VRPs.Validate(p, route.OriginASN) == RPKIInvalid {
			continue
		}
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}

	return cover.Aggregate(v4), cover.Aggregate(v6), nil
}

type sweepInterval struct {
	country    string
	policy     Policy
	start      u128
	end        u128
	rank       uint8
	sourceBits uint8
}

func betterInterval(a, b sweepInterval) bool {
	if a.rank != b.rank {
		return a.rank < b.rank
	}
	if a.sourceBits != b.sourceBits {
		return a.sourceBits > b.sourceBits
	}
	// At identical source authority and prefix specificity, a hard block wins fail-closed.
	if (a.policy == PolicyBlock) != (b.policy == PolicyBlock) {
		return a.policy == PolicyBlock
	}
	if a.country != b.country {
		return a.country < b.country
	}

	return a.policy < b.policy
}

type intervalHeap struct {
	items []sweepInterval
}

func (h *intervalHeap) Len() int           { return len(h.items) }
func (h *intervalHeap) Less(i, j int) bool { return betterInterval(h.items[i], h.items[j]) }
func (h *intervalHeap) Swap(i, j int)      { h.items[i], h.items[j] = h.items[j], h.items[i] }

func (h *intervalHeap) Push(x any) {
	if item, ok := x.(sweepInterval); ok {
		h.items = append(h.items, item)
	}
}

func (h *intervalHeap) Pop() any {
	n := len(h.items)
	item := h.items[n-1]
	h.items = h.items[:n-1]

	return item
}

type sweepEvent struct {
	interval sweepInterval
	pos      u128
	isStart  bool
}

func resolveFamily(
	obs []Observation,
	exclusions []netip.Prefix,
	dfz []netip.Prefix,
	is4 bool,
	opts MergeOptions,
	byPolicy map[Policy][]netip.Prefix,
) ([]netip.Prefix, []netip.Prefix, error) {
	if len(obs) == 0 {
		return nil, nil, nil
	}
	targetEnvelope := buildTargetEnvelope(obs, opts.TargetCountry)
	if len(targetEnvelope) == 0 {
		return nil, nil, nil
	}
	intervals := buildSweepIntervals(obs, exclusions, targetEnvelope, opts)
	rawByPolicy := sweepWinningPrefixes(intervals, is4, opts.TargetCountry)

	blocked := intersectSortedCovers(cover.Aggregate(rawByPolicy[PolicyBlock]), targetEnvelope, is4)
	if opts.RequireDFZAnnounced {
		blocked = intersectSortedCovers(blocked, dfz, is4)
	}

	var all []netip.Prefix
	for _, pol := range []Policy{Policy201, Policy202, Policy203} {
		ps := cover.Aggregate(rawByPolicy[pol])
		if opts.RequireDFZAnnounced {
			ps = intersectSortedCovers(ps, dfz, is4)
		}
		if len(ps) > 0 {
			byPolicy[pol] = ps
			all = append(all, ps...)
		}
	}
	merged := cover.Aggregate(all)
	if opts.TraceOracle != nil {
		opts.TraceOracle(true)
		defer opts.TraceOracle(false)
	}
	if err := verifySweepOracle(sweepOracle{
		byPolicy: byPolicy, targetCountry: opts.TargetCountry, intervals: intervals,
		blocked: blocked, envelope: targetEnvelope,
		out: merged, dfz: dfz, is4: is4, requireDFZ: opts.RequireDFZAnnounced,
	}); err != nil {
		return nil, nil, err
	}

	return merged, blocked, nil
}

func buildTargetEnvelope(obs []Observation, targetCountry string) []netip.Prefix {
	var candidates []netip.Prefix
	for _, o := range obs {
		if o.Country == targetCountry && o.wasRoutable {
			candidates = append(candidates, o.Prefix)
		}
	}
	if len(candidates) == 0 {
		return nil
	}

	return cover.Aggregate(candidates)
}

func overlapsSortedCoverBounds(sortedCover []netip.Prefix, pStart, pEnd u128) bool {
	idx := sort.Search(len(sortedCover), func(i int) bool {
		_, cEnd := prefixBounds(sortedCover[i])

		return cEnd.compare(pStart) >= 0
	})
	if idx >= len(sortedCover) {
		return false
	}
	cStart, _ := prefixBounds(sortedCover[idx])

	return cStart.compare(pEnd) <= 0
}

func buildSweepIntervals(
	obs []Observation,
	exclusions []netip.Prefix,
	targetEnvelope []netip.Prefix,
	opts MergeOptions,
) []sweepInterval {
	intervals := make([]sweepInterval, 0, len(targetEnvelope)*4+len(exclusions))
	for _, o := range obs {
		s, e := prefixBounds(o.Prefix)
		if (o.Country != opts.TargetCountry || !o.Policy.Routable()) &&
			!overlapsSortedCoverBounds(targetEnvelope, s, e) {
			continue
		}
		rank := o.Source.Rank()
		if o.Policy == PolicyBlock && rank > rankIP2Proxy {
			// Hard blocks from provider exclusions (VPN/proxy/hosting) or anonymous-IP
			// metadata take proxy-block authority (rank 15), carving out RIR/BGP country
			// allocations while remaining overridable by operator_override (rank 10).
			rank = rankIP2Proxy
		}
		intervals = append(intervals, sweepInterval{
			start:      s,
			end:        e,
			country:    o.Country,
			policy:     o.Policy,
			rank:       rank,
			sourceBits: o.SourceBits,
		})
	}
	for _, ex := range exclusions {
		s, e := prefixBounds(ex)
		if !overlapsSortedCoverBounds(targetEnvelope, s, e) {
			continue
		}
		// Static/operator exclusions have absolute priority (rank 0, max specificity).
		intervals = append(intervals, sweepInterval{
			start:      s,
			end:        e,
			policy:     PolicyBlock,
			rank:       0,
			sourceBits: ipv6BitLen,
		})
	}

	return intervals
}

func buildSweepEvents(intervals []sweepInterval, is4 bool) ([]sweepEvent, bool) {
	events := make([]sweepEvent, 0, len(intervals)*2)
	hasMaxEnd := false
	for _, iv := range intervals {
		events = append(events, sweepEvent{pos: iv.start, interval: iv, isStart: true})
		if iv.end.isMax(is4) {
			hasMaxEnd = true
		} else {
			events = append(events, sweepEvent{pos: iv.end.addOne(), isStart: false})
		}
	}
	slices.SortFunc(events, compareSweepEvents)

	return events, hasMaxEnd
}

func compareSweepEvents(a, b sweepEvent) int {
	if c := a.pos.compare(b.pos); c != 0 {
		return c
	}
	if a.isStart == b.isStart {
		return 0
	}
	if a.isStart {
		return -1
	}

	return 1
}

func sweepWinningPrefixes(
	intervals []sweepInterval,
	is4 bool,
	targetCountry string,
) map[Policy][]netip.Prefix {
	events, hasMaxEnd := buildSweepEvents(intervals, is4)
	out := make(map[Policy][]netip.Prefix)
	active := &intervalHeap{}
	heap.Init(active)

	i := 0
	for i < len(events) {
		curPos := events[i].pos
		for i < len(events) && events[i].pos == curPos {
			if events[i].isStart {
				heap.Push(active, events[i].interval)
			}
			i++
		}
		for active.Len() > 0 && active.items[0].end.less(curPos) {
			heap.Pop(active)
		}
		if active.Len() == 0 {
			continue
		}

		segEnd, ok := nextSegmentEnd(events, i, hasMaxEnd, is4)
		if !ok {
			break
		}
		winner := active.items[0]
		if winner.policy == PolicyBlock || (winner.country == targetCountry && winner.policy.Routable()) {
			out[winner.policy] = append(out[winner.policy], u128RangeToCIDRs(curPos, segEnd, is4)...)
		}
	}

	return out
}

func nextSegmentEnd(events []sweepEvent, nextIdx int, hasMaxEnd, is4 bool) (u128, bool) {
	switch {
	case nextIdx < len(events):
		return events[nextIdx].pos.subOne(), true
	case hasMaxEnd:
		return maxAddrU128(is4), true
	default:
		return u128{}, false
	}
}

func maxAddrU128(is4 bool) u128 {
	if is4 {
		return u128{lo: ipv4MaxLo}
	}

	return u128{hi: ^uint64(0), lo: ^uint64(0)}
}

// intersectSortedCovers returns the exact minimal CIDR cover of A ∩ B where both
// A and B are canonical sorted disjoint covers of the same address family.
func intersectSortedCovers(a, b []netip.Prefix, is4 bool) []netip.Prefix {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	var out []netip.Prefix
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		aStart, aEnd := prefixBounds(a[i])
		bStart, bEnd := prefixBounds(b[j])

		lo := aStart
		if lo.less(bStart) {
			lo = bStart
		}
		hi := aEnd
		if bEnd.less(hi) {
			hi = bEnd
		}
		if lo.compare(hi) <= 0 {
			out = append(out, u128RangeToCIDRs(lo, hi, is4)...)
		}
		if aEnd.less(bEnd) {
			i++
		} else {
			j++
		}
	}

	return cover.Aggregate(out)
}

type sweepOracle struct {
	byPolicy      map[Policy][]netip.Prefix
	targetCountry string
	intervals     []sweepInterval
	out           []netip.Prefix
	blocked       []netip.Prefix
	envelope      []netip.Prefix
	dfz           []netip.Prefix
	is4           bool
	requireDFZ    bool
}

// The oracle orders raw endpoints independently of the sweep events. A tournament
// tree keeps one leaf per input, so expiration removes exactly that observation.
type oracleIndex struct {
	starts []int
	ends   []int
	tree   []*sweepInterval
}

func newOracleIndex(intervals []sweepInterval) oracleIndex {
	n := len(intervals)
	starts := make([]int, n)
	for i := range starts {
		starts[i] = i
	}
	ends := slices.Clone(starts)
	slices.SortFunc(starts, func(i, j int) int {
		return intervals[i].start.compare(intervals[j].start)
	})
	slices.SortFunc(ends, func(i, j int) int {
		return intervals[i].end.compare(intervals[j].end)
	})

	// Keep a root even for empty input so the oracle still detects extra output.
	return oracleIndex{starts: starts, ends: ends, tree: make([]*sweepInterval, max(1, n)*oracleFanout)}
}

const oracleFanout = 2

func (idx *oracleIndex) update(i int, iv *sweepInterval) {
	node := len(idx.tree)/oracleFanout + i
	idx.tree[node] = iv
	for node > 1 {
		node /= oracleFanout
		left := node * oracleFanout
		winner := oracleWinner(idx.tree[left], idx.tree[left+1])
		if idx.tree[node] == winner {
			break
		}
		idx.tree[node] = winner
	}
}

// Keep the tie breaks independent of betterInterval and the sweep heap.
func oracleWinner(a, b *sweepInterval) *sweepInterval {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	case a.rank != b.rank:
		if a.rank < b.rank {
			return a
		}
	case a.sourceBits != b.sourceBits:
		if a.sourceBits > b.sourceBits {
			return a
		}
	case (a.policy == PolicyBlock) != (b.policy == PolicyBlock):
		if a.policy == PolicyBlock {
			return a
		}
	case a.country != b.country:
		if a.country < b.country {
			return a
		}
	case a.policy < b.policy:
		return a
	}

	return b
}

func (idx *oracleIndex) winnerAt(intervals []sweepInterval, pt u128, last *u128) *sweepInterval {
	for len(idx.starts) > 0 {
		i := idx.starts[0]
		if pt.less(intervals[i].start) {
			*last = intervals[i].start.subOne()

			break
		}
		idx.update(i, &intervals[i])
		idx.starts = idx.starts[1:]
	}
	for len(idx.ends) > 0 {
		i := idx.ends[0]
		if !intervals[i].end.less(pt) {
			if intervals[i].end.less(*last) {
				*last = intervals[i].end
			}

			break
		}
		idx.update(i, nil)
		idx.ends = idx.ends[1:]
	}

	return idx.tree[1]
}

type oracleCover []netip.Prefix

// ValidDisjoint requires strictly ordered closed intervals. Check the original
// prefixes before prefixBounds masks them or the cursor discards any entries.
func validOracleCover(prefixes []netip.Prefix, is4 bool) bool {
	var prevEnd u128
	for i, p := range prefixes {
		if !p.IsValid() || p != p.Masked() || p.Addr().Is4() != is4 || p.Addr().Is4In6() {
			return false
		}
		start, end := prefixBounds(p)
		if i > 0 && !prevEnd.less(start) {
			return false
		}
		prevEnd = end
	}

	return true
}

// Sorted disjoint prefixes let us discard expired entries permanently. Shorten
// the span to the last address at which membership is guaranteed unchanged.
func (c *oracleCover) contains(pt u128, last *u128) bool {
	for len(*c) > 0 {
		start, end := prefixBounds((*c)[0])
		if end.less(pt) {
			*c = (*c)[1:]

			continue
		}
		inside := !pt.less(start)
		if !inside {
			end = start.subOne()
		}
		if end.less(*last) {
			*last = end
		}

		return inside
	}

	return false
}

func (o *sweepOracle) validCovers() bool {
	if !validOracleCover(o.out, o.is4) || (o.requireDFZ && !validOracleCover(o.dfz, o.is4)) {
		return false
	}
	if !validOracleCover(o.blocked, o.is4) || !validOracleCover(o.envelope, o.is4) {
		return false
	}
	for pol, prefixes := range o.byPolicy {
		if !pol.Routable() || !validOracleCover(prefixes, o.is4) {
			return false
		}
	}

	return true
}

func verifySweepOracle(o sweepOracle) error {
	if !o.validCovers() {
		return ErrOracleMismatch
	}

	return o.scan(newOracleIndex(o.intervals))
}

func (o *sweepOracle) expectedPolicy(best *sweepInterval, announced, inTarget bool) Policy {
	if best == nil || !announced {
		return PolicyIgnore
	}
	if best.policy == PolicyBlock && inTarget {
		return PolicyBlock
	}
	if best.country == o.targetCountry && best.policy.Routable() {
		return best.policy
	}

	return PolicyIgnore
}

// Each decision holds throughout [pt, last], including both sides of every
// boundary. Sorting and tree updates cost O(I log I), the cover cursors O(P).
func (o *sweepOracle) scan(idx oracleIndex) error {
	out, dfz := oracleCover(o.out), oracleCover(o.dfz)
	blocked, envelope := oracleCover(o.blocked), oracleCover(o.envelope)
	policies := [...]Policy{Policy201, Policy202, Policy203}
	var covers [len(policies)]oracleCover
	for i, pol := range policies {
		covers[i] = o.byPolicy[pol]
	}

	var pt u128
	for {
		last := maxAddrU128(o.is4)
		best := idx.winnerAt(o.intervals, pt, &last)
		announced := !o.requireDFZ || dfz.contains(pt, &last)
		want := o.expectedPolicy(best, announced, envelope.contains(pt, &last))
		if blocked.contains(pt, &last) != (want == PolicyBlock) {
			return fmt.Errorf("%w: addr %s block mismatch", ErrOracleMismatch, u128ToAddr(pt, o.is4))
		}
		if got := out.contains(pt, &last); got != want.Routable() {
			return fmt.Errorf("%w: addr %s got=%t want=%t",
				ErrOracleMismatch, u128ToAddr(pt, o.is4), got, want.Routable())
		}
		for i, pol := range policies {
			if got := covers[i].contains(pt, &last); got != (pol == want) {
				return fmt.Errorf("%w: addr %s policy=%s got=%t want=%t",
					ErrOracleMismatch, u128ToAddr(pt, o.is4), pol, got, pol == want)
			}
		}
		if last.isMax(o.is4) {
			return nil
		}
		pt = last.addOne()
	}
}

// SpecialUsePrefixes returns RFC 6890 special-use / bogon address blocks that
// must never be advertised or routed to a country exit.
func SpecialUsePrefixes(excludeDoc, strictIPv6Global bool) ([]netip.Prefix, []netip.Prefix) {
	v4 := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
	v6 := []netip.Prefix{
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("100::/64"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}
	if strictIPv6Global {
		// Subtract everything outside 2000::/3 (0000::/3 = 0000::/3? No: 0000::/3 is 0..1fff,
		// so complement of 2000::/3 is 0000::/3, 4000::/2, 8000::/1).
		v6 = append(v6,
			netip.MustParsePrefix("::/3"),
			netip.MustParsePrefix("4000::/2"),
			netip.MustParsePrefix("8000::/1"),
		)
	}
	if excludeDoc {
		v4 = append(v4,
			netip.MustParsePrefix("192.0.2.0/24"),
			netip.MustParsePrefix("198.51.100.0/24"),
			netip.MustParsePrefix("203.0.113.0/24"),
		)
		v6 = append(v6, netip.MustParsePrefix("2001:db8::/32"))
	}

	return v4, v6
}

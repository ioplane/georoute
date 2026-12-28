package provenance

import (
	"errors"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/ioplane/georoute/internal/cover"
)

func TestMergeAssociativityAndOrderIndependence(t *testing.T) {
	t.Parallel()
	for seed := range uint64(16) {
		checkMergeProperties(t, seed, ^seed)
	}
}

func FuzzMergeAssociativityAndOrderIndependence(f *testing.F) {
	f.Add(uint64(0), ^uint64(0))
	f.Add(uint64(1), uint64(2))
	f.Add(^uint64(0), uint64(0))
	f.Fuzz(checkMergeProperties)
}

func checkMergeProperties(t *testing.T, hi, lo uint64) {
	t.Helper()
	rng := rand.New(rand.NewPCG(hi, lo))
	obs := slices.Concat(familyObservations(rng, true), familyObservations(rng, false))
	shuffled := slices.Clone(obs)
	rng.Shuffle(len(obs), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })

	announcements := make([]DFZRoute, 0, len(obs))
	for i, item := range obs {
		if i%3 != 1 {
			announcements = append(announcements, DFZRoute{Prefix: item.Prefix, OriginASN: item.OriginASN})
		}
	}
	table, err := NewVRPTable([]VRP{
		{Prefix: netip.PrefixFrom(netip.IPv4Unspecified(), 24), MaxLength: ipv4BitLen, ASN: 64496},
		{Prefix: netip.PrefixFrom(netip.IPv6Unspecified(), 64), MaxLength: ipv6BitLen, ASN: 64496},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, vrps := range []*VRPTable{nil, table} {
		for _, dfz := range []bool{false, true} {
			opts := MergeOptions{
				TargetCountry: "UZ", VRPs: vrps, RejectRPKIInvalid: vrps != nil,
				RequireDFZAnnounced: dfz, DFZAnnounced: announcements,
			}
			want, mergeErr := Merge(obs, opts)
			if mergeErr != nil {
				t.Fatalf("seed %x/%x: %v", hi, lo, mergeErr)
			}
			got, shuffleErr := Merge(shuffled, opts)
			if shuffleErr != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("seed %x/%x dfz=%t vrps=%t: got %+v, %v, want %+v", hi, lo, dfz, vrps != nil, got, shuffleErr, want)
			}
			checkFamilyOracles(t, rng, shuffled, opts, got)
		}
	}
}

func familyObservations(rng *rand.Rand, is4 bool) []Observation {
	prefix := func(pos u128, hostBits int) netip.Prefix {
		addr := u128ToAddr(pos, is4)

		return netip.PrefixFrom(addr, addr.BitLen()-hostBits).Masked()
	}
	first := prefix(u128{}, 3)
	nested := prefix(u128{}, 2)
	adjacent := prefix(u128{lo: 4}, 2)
	last := prefix(maxAddrU128(is4), 0)
	obs := []Observation{
		{Prefix: first, Source: SourceRIR, Country: "UZ", Policy: Policy201, OriginASN: 64496},
		{Prefix: nested, Source: SourceRIR, Country: "UZ", Policy: Policy203, OriginASN: 64496},
		{Prefix: nested, Source: SourceRIR, Country: "UZ", Policy: Policy202, OriginASN: 64497},
		{Prefix: adjacent, Source: SourceGeofeed, Country: "UZ", Policy: Policy203, OriginASN: 64496},
		{Prefix: adjacent, Source: SourceGeofeed, Country: "DE", Policy: Policy201, OriginASN: 64497},
		{Prefix: last, Source: SourceOperatorOverride, Country: "UZ", Policy: Policy201, OriginASN: 64496},
		{Prefix: prefix(u128{}, 0), Source: SourceIP2Proxy, Policy: PolicyBlock},
		{Prefix: prefix(u128{}, 0), Source: SourceIP2Proxy, Country: "UZ", Policy: Policy201, OriginASN: 64496},
	}

	sources := [...]Source{SourceRIR, SourceOperatorOverride, SourceGeofeed, SourceDBIP, SourceIP2Proxy}
	policies := [...]Policy{Policy201, Policy202, Policy203, PolicyBlock, PolicyIgnore}
	countries := [...]string{"UZ", "DE"}
	count := rng.IntN(65 - len(obs))
	for range count {
		pos := u128{hi: rng.Uint64(), lo: rng.Uint64()}
		if is4 {
			pos = u128{lo: pos.lo & ipv4MaxLo}
		}
		p := prefix(pos, rng.IntN(last.Bits()))
		if p.Addr().Is4In6() {
			continue
		}
		obs = append(obs, Observation{
			Prefix: p, Source: sources[rng.IntN(len(sources))], Policy: policies[rng.IntN(len(policies))],
			Country: countries[rng.IntN(len(countries))], OriginASN: 64496 + rng.Uint32N(2),
		})
	}

	return obs
}

func TestMergeRejectsMappedPrefix(t *testing.T) {
	t.Parallel()
	mapped := netip.AddrFrom16(netip.IPv4Unspecified().As16())
	obs := []Observation{
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Source: SourceRIR, Country: "UZ"},
		{Prefix: netip.PrefixFrom(mapped, 96), Source: SourceRIR, Country: "UZ"},
	}
	for _, dfz := range []bool{false, true} {
		got, err := Merge(obs, MergeOptions{TargetCountry: "UZ", RequireDFZAnnounced: dfz})
		if !errors.Is(err, ErrInvalidObservation) || !reflect.DeepEqual(got, MergeResult{}) {
			t.Fatalf("dfz=%t: mapped prefix produced %+v, %v", dfz, got, err)
		}
	}
}

func TestOracleRejectsExtraPolicyCoverage(t *testing.T) {
	t.Parallel()
	parent := netip.MustParsePrefix("2001:db8::/48")
	island := netip.MustParsePrefix("2001:db8:0:1::/64")
	start, end := prefixBounds(parent)
	whole := []netip.Prefix{parent}
	for _, requireDFZ := range []bool{false, true} {
		for _, extra := range []Policy{Policy201, Policy202, Policy203, PolicyBlock} {
			winner := Policy201
			if extra == winner {
				winner = Policy202
			}
			o := sweepOracle{
				intervals: []sweepInterval{{start: start, end: end, country: "UZ", policy: winner}},
				byPolicy:  map[Policy][]netip.Prefix{winner: whole, extra: {island}},
				out:       whole, dfz: whole, targetCountry: "UZ", requireDFZ: requireDFZ,
			}
			if err := verifySweepOracle(o); !errors.Is(err, ErrOracleMismatch) {
				t.Fatalf("dfz=%t extra=%s: expected oracle mismatch, got %v", requireDFZ, extra, err)
			}
		}
	}
}

func TestOracleRejectsMalformedCovers(t *testing.T) {
	t.Parallel()
	upper := netip.MustParsePrefix("203.0.113.128/25")
	lower := netip.MustParsePrefix("203.0.113.0/25")
	start, end := prefixBounds(upper)
	whole := []netip.Prefix{upper}
	for _, tc := range []struct {
		name string
		bad  []netip.Prefix
	}{
		{"unsorted", []netip.Prefix{upper, lower}},
		{"nested", []netip.Prefix{upper, netip.MustParsePrefix("203.0.113.192/26")}},
		{"shared endpoint", []netip.Prefix{upper, netip.MustParsePrefix("203.0.113.255/32")}},
		{"duplicate", []netip.Prefix{upper, upper}},
		{"wrong family", []netip.Prefix{upper, netip.MustParsePrefix("2001:db8::/64")}},
		{"invalid", []netip.Prefix{upper, {}}},
		{"host bits", []netip.Prefix{netip.MustParsePrefix("203.0.113.129/25")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			o := sweepOracle{
				intervals: []sweepInterval{{start: start, end: end, country: "UZ", policy: Policy201}},
				byPolicy:  map[Policy][]netip.Prefix{Policy201: whole},
				out:       whole, dfz: tc.bad, targetCountry: "UZ", is4: true,
			}
			if err := verifySweepOracle(o); err != nil {
				t.Fatalf("unused DFZ cover: %v", err)
			}
			o.requireDFZ = true
			if err := verifySweepOracle(o); !errors.Is(err, ErrOracleMismatch) {
				t.Fatalf("DFZ: expected mismatch, got %v", err)
			}
			o.requireDFZ = false
			o.dfz, o.out = nil, tc.bad
			if err := verifySweepOracle(o); !errors.Is(err, ErrOracleMismatch) {
				t.Fatalf("out: expected mismatch, got %v", err)
			}
			for _, pol := range []Policy{Policy201, Policy202, Policy203, PolicyBlock} {
				o.intervals[0].policy = pol
				o.byPolicy = map[Policy][]netip.Prefix{pol: tc.bad}
				o.out = whole
				if !pol.Routable() {
					o.out = nil
				}
				if err := verifySweepOracle(o); !errors.Is(err, ErrOracleMismatch) {
					t.Fatalf("policy %s: expected mismatch, got %v", pol, err)
				}
			}
		})
	}
}

func TestOracleRejectsMappedIPv6Covers(t *testing.T) {
	t.Parallel()
	addr := netip.MustParseAddr("192.0.2.0")
	mapped := []netip.Prefix{netip.PrefixFrom(netip.AddrFrom16(addr.As16()), 120)}
	for name, o := range map[string]sweepOracle{
		"out":      {out: mapped},
		"dfz":      {dfz: mapped, requireDFZ: true},
		"byPolicy": {byPolicy: map[Policy][]netip.Prefix{Policy201: mapped}},
	} {
		// A later coverage mismatch would mask a missing validation check.
		if o.validCovers() {
			t.Errorf("%s: accepted IPv4-mapped IPv6 prefix", name)
		}
		if err := verifySweepOracle(o); !errors.Is(err, ErrOracleMismatch) {
			t.Errorf("%s: expected mismatch, got %v", name, err)
		}
	}
}

func TestOracleUnsortedExtraCoverage(t *testing.T) {
	t.Parallel()
	upper := netip.MustParsePrefix("203.0.113.128/25")
	lower := netip.MustParsePrefix("203.0.113.0/25")
	o := sweepOracle{out: []netip.Prefix{upper, lower}, is4: true}
	if bruteMatches(o, nil, lower.Addr()) {
		t.Fatal("brute force missed the extra lower half of the cover")
	}
	o.byPolicy = map[Policy][]netip.Prefix{Policy201: o.out}
	o.out = nil
	if bruteMatches(o, nil, lower.Addr()) {
		t.Fatal("brute force missed the extra lower half of the policy cover")
	}
}

func TestOracleCrossingIntervals(t *testing.T) {
	t.Parallel()
	// The two intervals cross the low-word carry and neither contains the other.
	left := netip.MustParsePrefix("2001:db8::/64")
	right := netip.MustParsePrefix("2001:db8:0:1::/64")
	start, mid := prefixBounds(left)
	next, end := prefixBounds(right)
	o := sweepOracle{
		targetCountry: "UZ",
		intervals: []sweepInterval{
			{start: start, end: next, country: "UZ", policy: Policy201, rank: rankRIR},
			{start: mid, end: end, country: "UZ", policy: Policy202, rank: rankGeofeed},
		},
		out: []netip.Prefix{netip.MustParsePrefix("2001:db8::/63")},
		byPolicy: map[Policy][]netip.Prefix{
			Policy201: u128RangeToCIDRs(start, mid.subOne(), false),
			Policy202: {netip.PrefixFrom(u128ToAddr(mid, false), ipv6BitLen), right},
		},
	}
	rng := rand.New(rand.NewPCG(3, 4))
	checkOracleReference(t, rng, o, true)
	o.byPolicy[Policy202] = []netip.Prefix{right}
	checkOracleReference(t, rng, o, false)
	o.intervals = nil
	checkOracleReference(t, rng, o, false)
}

func checkFamilyOracles(t *testing.T, rng *rand.Rand, obs []Observation, opts MergeOptions, got MergeResult) {
	t.Helper()
	v4, v6, _, err := prepareObservations(obs, opts)
	if err != nil {
		t.Fatal(err)
	}
	dfz4, dfz6, err := validDFZCover(opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range []struct {
		byPolicy map[Policy][]netip.Prefix
		input    []Observation
		out      []netip.Prefix
		blocked  []netip.Prefix
		dfz      []netip.Prefix
		is4      bool
	}{
		{got.ByPolicyV4, v4, got.IPv4, got.BlockedV4, dfz4, true},
		{got.ByPolicyV6, v6, got.IPv6, got.BlockedV6, dfz6, false},
	} {
		envelope := buildTargetEnvelope(family.input, opts.TargetCountry)
		o := sweepOracle{
			intervals: buildSweepIntervals(family.input, nil, envelope, opts),
			byPolicy:  family.byPolicy, targetCountry: opts.TargetCountry, out: family.out,
			blocked: family.blocked, envelope: envelope,
			dfz: family.dfz, is4: family.is4, requireDFZ: opts.RequireDFZAnnounced,
		}
		checkOracleReference(t, rng, o, true)
		// Toggle the combined cover even if DFZ or a foreign winner removed every route.
		if len(o.out) == 0 {
			o.out = []netip.Prefix{family.input[0].Prefix}
		} else {
			o.out = o.out[1:]
		}
		checkOracleReference(t, rng, o, false)
	}
}

func oracleProbes(o sweepOracle) []u128 {
	probes := []u128{{}}
	add := func(start, end u128) {
		probes = append(probes, start, end)
		if start != (u128{}) {
			probes = append(probes, start.subOne())
		}
		if !end.isMax(o.is4) {
			probes = append(probes, end.addOne())
		}
	}
	for _, iv := range o.intervals {
		add(iv.start, iv.end)
	}
	for _, ps := range [][]netip.Prefix{
		o.out, o.dfz, o.blocked, o.envelope,
		o.byPolicy[Policy201], o.byPolicy[Policy202], o.byPolicy[Policy203], o.byPolicy[PolicyBlock],
	} {
		for _, p := range ps {
			add(prefixBounds(p))
		}
	}
	slices.SortFunc(probes, u128.compare)

	return slices.Compact(probes)
}

func bruteWinnerAt(intervals []sweepInterval, pt u128) *sweepInterval {
	var best *sweepInterval
	for i := range intervals {
		iv := &intervals[i]
		if pt.less(iv.start) || iv.end.less(pt) {
			continue
		}
		if best == nil || betterInterval(*iv, *best) {
			best = iv
		}
	}

	return best
}

func checkOracleReference(t *testing.T, rng *rand.Rand, o sweepOracle, valid bool) {
	t.Helper()
	if len(o.intervals) > 64 {
		t.Fatalf("brute-force input too large: %d", len(o.intervals))
	}
	probes := oracleProbes(o)
	brute := make([]*sweepInterval, len(probes))
	idx := newOracleIndex(o.intervals)
	matches := true
	for i, pt := range probes {
		brute[i] = bruteWinnerAt(o.intervals, pt)
		last := maxAddrU128(o.is4)
		winner := idx.winnerAt(o.intervals, pt, &last)
		if !samePriority(brute[i], winner) {
			t.Fatalf("winner at %v: got %+v, want %+v", u128ToAddr(pt, o.is4), winner, brute[i])
		}
		if !bruteMatches(o, brute[i], u128ToAddr(pt, o.is4)) {
			matches = false
		}
	}
	err := verifySweepOracle(o)
	if matches != valid || (err == nil) != matches || (err != nil && !errors.Is(err, ErrOracleMismatch)) {
		t.Fatalf("is4=%t dfz=%t: oracle=%v brute=%t valid=%t", o.is4, o.requireDFZ, err, matches, valid)
	}
	if valid {
		checkMergeTrees(t, rng, o, probes, brute)
	}
}

// Each node uses one split for all spans. Keep the original winning intervals,
// including foreign and blocked winners, until the root is projected.
func randomMergeTree(rng *rand.Rand, intervals []sweepInterval, probes []u128) []*sweepInterval {
	if len(intervals) <= 1 {
		leaf := make([]*sweepInterval, len(probes))
		for i := range intervals {
			iv := &intervals[i]
			for j, pt := range probes {
				if !pt.less(iv.start) && !iv.end.less(pt) {
					leaf[j] = iv
				}
			}
		}

		return leaf
	}
	split := 1 + rng.IntN(len(intervals)-1)
	left := randomMergeTree(rng, intervals[:split], probes)
	right := randomMergeTree(rng, intervals[split:], probes)
	for i := range left {
		left[i] = oracleWinner(left[i], right[i])
	}

	return left
}

func projectWinners(
	o sweepOracle,
	probes []u128,
	winners []*sweepInterval,
) ([]netip.Prefix, map[Policy][]netip.Prefix) {
	byPolicy := make(map[Policy][]netip.Prefix)
	var all []netip.Prefix
	for i := 0; i < len(probes); {
		start := probes[i]
		pol := brutePolicy(o, winners[i], u128ToAddr(start, o.is4))
		i++
		for i < len(probes) && brutePolicy(o, winners[i], u128ToAddr(probes[i], o.is4)) == pol {
			i++
		}
		if !pol.Routable() {
			continue
		}
		end := maxAddrU128(o.is4)
		if i < len(probes) {
			end = probes[i].subOne()
		}
		ps := u128RangeToCIDRs(start, end, o.is4)
		byPolicy[pol] = append(byPolicy[pol], ps...)
		all = append(all, ps...)
	}

	return cover.Aggregate(all), byPolicy
}

func checkMergeTrees(t *testing.T, rng *rand.Rand, o sweepOracle, probes []u128, brute []*sweepInterval) {
	t.Helper()
	want, wantPolicies := projectWinners(o, probes, brute)
	for tree := range 2 {
		winners := randomMergeTree(rng, o.intervals, probes)
		for i, winner := range winners {
			if !samePriority(brute[i], winner) {
				t.Fatalf("tree %d at %v: got %+v, want %+v", tree, u128ToAddr(probes[i], o.is4), winner, brute[i])
			}
		}
		out, policies := projectWinners(o, probes, winners)
		if !slices.Equal(out, want) || !reflect.DeepEqual(policies, wantPolicies) {
			t.Fatalf("tree %d: got %v %v, brute force %v %v", tree, out, policies, want, wantPolicies)
		}
		if !slices.Equal(out, o.out) || !reflect.DeepEqual(policies, o.byPolicy) {
			t.Fatalf("tree %d: got %v %v, Merge %v %v", tree, out, policies, o.out, o.byPolicy)
		}
	}
}

func samePriority(a, b *sweepInterval) bool {
	if a == nil || b == nil {
		return a == b
	}

	return a.rank == b.rank && a.sourceBits == b.sourceBits && a.country == b.country && a.policy == b.policy
}

func bruteContains(prefixes []netip.Prefix, addr netip.Addr) bool {
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(addr) })
}

func brutePolicy(o sweepOracle, best *sweepInterval, addr netip.Addr) Policy {
	if best == nil || best.country != o.targetCountry || !best.policy.Routable() {
		return PolicyIgnore
	}
	if o.requireDFZ && !bruteContains(o.dfz, addr) {
		return PolicyIgnore
	}

	return best.policy
}

func bruteMatches(o sweepOracle, best *sweepInterval, addr netip.Addr) bool {
	blocked := best != nil && best.policy == PolicyBlock && bruteContains(o.envelope, addr) &&
		(!o.requireDFZ || bruteContains(o.dfz, addr))
	if bruteContains(o.blocked, addr) != blocked {
		return false
	}
	want := brutePolicy(o, best, addr)
	if bruteContains(o.out, addr) != want.Routable() {
		return false
	}
	for _, policy := range []Policy{Policy201, Policy202, Policy203, PolicyBlock} {
		if bruteContains(o.byPolicy[policy], addr) != (policy == want) {
			return false
		}
	}

	return true
}

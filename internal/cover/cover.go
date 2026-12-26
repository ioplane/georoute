// Package cover implements exact minimal CIDR covers, interval subtraction
// with boundary-point oracle verification, and arbitrary-precision set diffs.
package cover

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

const (
	ipv4Bits               = 32
	ipv6Bits               = 128
	uint64Bits             = 64
	ipv6HalfBytes          = 8
	rangePartsCount        = 2
	siblingStep            = 2
	boundaryCandidateCount = 4
	oldMemberBit           = uint8(1)
	nextMemberBit          = uint8(2)

	// FamilyAll keeps both IPv4 and IPv6 prefixes.
	FamilyAll = "all"
	// FamilyIPv4 keeps only IPv4 prefixes.
	FamilyIPv4 = "ipv4"
	// FamilyIPv6 keeps only IPv6 prefixes.
	FamilyIPv6 = "ipv6"
)

var (
	// ErrInvalidPrefix reports a noncanonical, /0 default-route, or 4-in-6 prefix.
	ErrInvalidPrefix = errors.New("invalid CIDR prefix")
	// ErrEmptyCover reports an empty prefix set where a non-empty cover is required.
	ErrEmptyCover = errors.New("empty CIDR cover")
	// ErrNonMinimalCover reports unsorted, overlapping, or sibling-mergeable prefixes.
	ErrNonMinimalCover = errors.New("nonminimal CIDR cover")
	// ErrOracleMismatch reports a boundary-point verification mismatch after subtraction.
	ErrOracleMismatch = errors.New("difference oracle verification failed")
)

// Aggregate merges adjacent and overlapping prefixes into the minimal covering set.
// It never mutates the caller's input slice.
func Aggregate(in []netip.Prefix) []netip.Prefix {
	if len(in) == 0 {
		return nil
	}

	work := make([]netip.Prefix, len(in))
	for i, p := range in {
		work[i] = p.Masked()
	}

	slices.SortFunc(work, func(a, b netip.Prefix) int {
		if addrCmp := a.Addr().Compare(b.Addr()); addrCmp != 0 {
			return addrCmp
		}

		return cmp.Compare(a.Bits(), b.Bits())
	})

	deduped := make([]netip.Prefix, 0, len(work))
	for _, p := range work {
		if n := len(deduped); n > 0 && deduped[n-1].Bits() <= p.Bits() && deduped[n-1].Contains(p.Addr()) {
			continue
		}
		deduped = append(deduped, p)
	}

	for {
		merged := make([]netip.Prefix, 0, len(deduped))
		i := 0
		changed := false

		for i < len(deduped) {
			if i+1 < len(deduped) && CanMerge(deduped[i], deduped[i+1]) {
				parent := netip.PrefixFrom(deduped[i].Addr(), deduped[i].Bits()-1).Masked()
				merged = append(merged, parent)
				i += siblingStep
				changed = true

				continue
			}
			merged = append(merged, deduped[i])
			i++
		}

		deduped = merged
		if !changed {
			break
		}
	}

	return deduped
}

// CanMerge reports whether two disjoint prefixes are siblings that merge into
// a single covering parent prefix.
func CanMerge(a, b netip.Prefix) bool {
	if !a.IsValid() || !b.IsValid() {
		return false
	}
	a = a.Masked()
	b = b.Masked()
	if a == b || a.Bits() != b.Bits() || a.Bits() <= 0 {
		return false
	}
	if a.Addr().Is4In6() || b.Addr().Is4In6() || a.Addr().Is4() != b.Addr().Is4() {
		return false
	}
	parentA := netip.PrefixFrom(a.Addr(), a.Bits()-1).Masked()
	parentB := netip.PrefixFrom(b.Addr(), b.Bits()-1).Masked()

	return parentA == parentB && parentA.Contains(a.Addr()) && parentA.Contains(b.Addr())
}

// LastAddr returns the inclusive last IP address covered by p.
func LastAddr(p netip.Prefix) netip.Addr {
	if p.Addr().Is4() {
		b := p.Addr().As4()
		shift := min(max(0, p.Bits()), ipv4Bits)
		var hostMask uint32
		if shift < ipv4Bits {
			hostMask = ^uint32(0) >> shift
		}
		binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(b[:])|hostMask)

		return netip.AddrFrom4(b)
	}
	b := p.Addr().As16()
	bits := min(max(0, p.Bits()), ipv6Bits)
	var hiMask, loMask uint64
	if bits < uint64Bits {
		hiMask = ^uint64(0) >> bits
		loMask = ^uint64(0)
	} else if bits < ipv6Bits {
		loMask = ^uint64(0) >> (bits - uint64Bits)
	}
	hi := binary.BigEndian.Uint64(b[:ipv6HalfBytes]) | hiMask
	lo := binary.BigEndian.Uint64(b[ipv6HalfBytes:]) | loMask
	binary.BigEndian.PutUint64(b[:ipv6HalfBytes], hi)
	binary.BigEndian.PutUint64(b[ipv6HalfBytes:], lo)

	return netip.AddrFrom16(b)
}

// RangeToCIDRs converts an inclusive IP range [start, end] to its exact minimal CIDR cover.
func RangeToCIDRs(start, end netip.Addr) []netip.Prefix {
	if !start.IsValid() || !end.IsValid() || start.Is4In6() || end.Is4In6() ||
		start.Is4() != end.Is4() || start.Compare(end) > 0 {
		return nil
	}

	return rangeToCIDRsRaw(start, end)
}

func rangeToCIDRsRaw(start, end netip.Addr) []netip.Prefix {
	if !start.IsValid() || !end.IsValid() || start.Is4() != end.Is4() || start.Compare(end) > 0 {
		return nil
	}

	bits := ipv4Bits
	if start.Is6() {
		bits = ipv6Bits
	}

	var out []netip.Prefix
	for start.Compare(end) <= 0 {
		mask := bits
		for mask > 0 {
			tryMask := mask - 1
			prefix := netip.PrefixFrom(start, tryMask).Masked()
			if prefix.Addr() != start || LastAddr(prefix).Compare(end) > 0 {
				break
			}
			mask = tryMask
		}
		prefix := netip.PrefixFrom(start, mask).Masked()
		out = append(out, prefix)
		nextStart := LastAddr(prefix).Next()
		if !nextStart.IsValid() {
			break
		}
		start = nextStart
	}

	return out
}

// ParseRange parses an "a.b.c.d-e.f.g.h" range string into canonical CIDR prefixes.
func ParseRange(s string) []netip.Prefix {
	parts := strings.SplitN(s, "-", rangePartsCount)
	if len(parts) != rangePartsCount {
		return nil
	}
	start, errA := netip.ParseAddr(strings.TrimSpace(parts[0]))
	end, errB := netip.ParseAddr(strings.TrimSpace(parts[1]))
	if errA != nil || errB != nil || start.Is4In6() || end.Is4In6() {
		return nil
	}

	return RangeToCIDRs(start, end)
}

// CanonicalInput validates that every prefix is valid, masked, and non-4in6,
// then returns the minimal aggregated cover without mutating ps.
func CanonicalInput(ps []netip.Prefix) ([]netip.Prefix, error) {
	for _, p := range ps {
		if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() {
			return nil, fmt.Errorf("%w: noncanonical CIDR %s", ErrInvalidPrefix, p)
		}
	}

	return Aggregate(slices.Clone(ps)), nil
}

// RejectZeroLength rejects invalid, unmasked, 4-in-6, or /0 default-route prefixes.
func RejectZeroLength(ps []netip.Prefix, label string) error {
	for _, p := range ps {
		if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() {
			return fmt.Errorf("%w: %s: %s", ErrInvalidPrefix, label, p)
		}
		if p.Bits() == 0 {
			return fmt.Errorf("%w: %s: default route %s is forbidden", ErrInvalidPrefix, label, p)
		}
	}

	return nil
}

// Difference computes the minimal cover of src \ cuts where both src and cuts
// are sorted disjoint covers.
func Difference(src, cuts []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0)
	for _, p := range src {
		start, end := p.Addr(), LastAddr(p)
		for len(cuts) > 0 && cuts[0].Addr().Compare(end) <= 0 {
			cut := cuts[0]
			right := LastAddr(cut)
			if cut.Addr().Compare(start) > 0 {
				out = append(out, rangeToCIDRsRaw(start, cut.Addr().Prev())...)
			}
			if right.Compare(end) >= 0 {
				start = netip.Addr{}

				break
			}
			if right.Compare(start) >= 0 {
				start = right.Next()
			}
			cuts = cuts[1:]
		}
		if start == p.Addr() {
			out = append(out, p)
		} else if start.IsValid() {
			out = append(out, rangeToCIDRsRaw(start, end)...)
		}
	}

	return Aggregate(out)
}

// SubtractPrefixes computes Aggregate(in) \ Aggregate(excluded) and rejects an empty result.
func SubtractPrefixes(in, excluded []netip.Prefix) ([]netip.Prefix, error) {
	src, err := CanonicalInput(in)
	if err != nil {
		return nil, err
	}
	cuts, err := CanonicalInput(excluded)
	if err != nil {
		return nil, err
	}
	out := Difference(src, cuts)
	if len(out) == 0 {
		return nil, ErrEmptyCover
	}

	return out, nil
}

// VerifyMinimalCover checks that prefixes form a non-empty, strictly sorted,
// pairwise-disjoint, non-sibling-mergeable cover disjoint from excluded.
func VerifyMinimalCover(prefixes, excluded []netip.Prefix) error {
	if len(prefixes) == 0 {
		return ErrEmptyCover
	}
	cuts, err := CanonicalInput(excluded)
	if err != nil {
		return err
	}
	var prev netip.Prefix
	for _, p := range prefixes {
		if !isOrderedMinimalPrefix(prev, p) {
			return fmt.Errorf("%w: nonminimal cover at %s", ErrNonMinimalCover, p)
		}
		for len(cuts) > 0 && LastAddr(cuts[0]).Less(p.Addr()) {
			cuts = cuts[1:]
		}
		if len(cuts) > 0 && cuts[0].Overlaps(p) {
			return fmt.Errorf("%w: %s overlaps %s", ErrNonMinimalCover, p, cuts[0])
		}
		prev = p
	}

	return nil
}

func isOrderedMinimalPrefix(prev, cur netip.Prefix) bool {
	if !cur.IsValid() || cur != cur.Masked() || cur.Addr().Is4In6() {
		return false
	}
	if !prev.IsValid() {
		return true
	}

	return prev.Addr().Less(cur.Addr()) && !prev.Overlaps(cur) && !CanMerge(prev, cur)
}

// SubtractAndVerifyFamily computes Aggregate(src) \ Aggregate(blocks) within one
// address family, checks VerifyMinimalCover, and verifies the boundary-point oracle.
func SubtractAndVerifyFamily(src, blocks []netip.Prefix) ([]netip.Prefix, error) {
	if err := validateSameFamily(src, blocks); err != nil {
		return nil, err
	}
	srcAgg := Aggregate(slices.Clone(src))
	blocksAgg := Aggregate(slices.Clone(blocks))
	if err := RejectZeroLength(srcAgg, "aggregated source"); err != nil {
		return nil, err
	}
	out := Difference(srcAgg, blocksAgg)
	if err := RejectZeroLength(out, "output"); err != nil {
		return nil, err
	}
	if len(out) > 0 {
		if err := VerifyMinimalCover(out, blocksAgg); err != nil {
			return nil, err
		}
	}
	if err := verifyDifferenceOracle(srcAgg, blocksAgg, out); err != nil {
		return nil, err
	}

	return out, nil
}

func validateSameFamily(a, b []netip.Prefix) error {
	var (
		hasFamily bool
		wantV4    bool
	)
	for _, group := range [][]netip.Prefix{a, b} {
		for _, p := range group {
			if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() {
				return fmt.Errorf("%w: %s", ErrInvalidPrefix, p)
			}
			if !hasFamily {
				hasFamily = true
				wantV4 = p.Addr().Is4()
			} else if p.Addr().Is4() != wantV4 {
				return fmt.Errorf("%w: mixed address families at %s", ErrInvalidPrefix, p)
			}
		}
	}

	return nil
}

func verifyDifferenceOracle(src, blocks, out []netip.Prefix) error {
	for _, group := range [][]netip.Prefix{src, blocks, out} {
		for _, p := range group {
			if err := verifyPrefixBoundaries(src, blocks, out, p); err != nil {
				return err
			}
		}
	}

	return nil
}

func verifyPrefixBoundaries(src, blocks, out []netip.Prefix, p netip.Prefix) error {
	is4 := p.Addr().Is4()
	first := p.Addr()
	last := LastAddr(p)
	candidates := [boundaryCandidateCount]netip.Addr{first, last, first.Prev(), last.Next()}
	for _, addr := range candidates {
		if !addr.IsValid() || addr.Is4() != is4 {
			continue
		}
		got := ContainsAddrSorted(out, addr)
		want := ContainsAddrSorted(src, addr) && !ContainsAddrSorted(blocks, addr)
		if got != want {
			return fmt.Errorf("%w: %s (got=%t want=%t)", ErrOracleMismatch, addr, got, want)
		}
	}

	return nil
}

// ContainsAddrSorted reports whether sorted disjoint prefixes ps cover addr.
func ContainsAddrSorted(ps []netip.Prefix, addr netip.Addr) bool {
	idx := sort.Search(len(ps), func(i int) bool {
		return LastAddr(ps[i]).Compare(addr) >= 0
	})

	return idx < len(ps) && ps[idx].Contains(addr)
}

// FilterByFamily filters prefixes by FamilyAll, FamilyIPv4, or FamilyIPv6.
func FilterByFamily(ps []netip.Prefix, family string) []netip.Prefix {
	if family == FamilyAll {
		return ps
	}
	wantV4 := family == FamilyIPv4
	out := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
		if !p.IsValid() || p.Addr().Is4() == wantV4 {
			out = append(out, p)
		}
	}

	return out
}

// PrefixDiff returns sorted exact-prefix additions (next \ old) and deletions (old \ next)
// compared as discrete prefix entries rather than address sets.
func PrefixDiff(old, next []netip.Prefix) ([]netip.Prefix, []netip.Prefix) {
	var add, del []netip.Prefix
	membership := make(map[netip.Prefix]uint8, len(old)+len(next))
	for _, p := range old {
		membership[p.Masked()] |= oldMemberBit
	}
	for _, p := range next {
		membership[p.Masked()] |= nextMemberBit
	}
	for p, mask := range membership {
		switch mask {
		case oldMemberBit:
			del = append(del, p)
		case nextMemberBit:
			add = append(add, p)
		default:
		}
	}
	slices.SortFunc(add, netip.Prefix.Compare)
	slices.SortFunc(del, netip.Prefix.Compare)

	return add, del
}

// RenderLines joins prefixes one per line without a trailing newline.
func RenderLines(prefixes []netip.Prefix) string {
	if len(prefixes) == 0 {
		return ""
	}
	lines := make([]string, len(prefixes))
	for i, p := range prefixes {
		lines[i] = p.String()
	}

	return strings.Join(lines, "\n")
}

// JoinCSV formats prefixes separated by ", " for nftables set literals.
func JoinCSV(prefixes []netip.Prefix) string {
	if len(prefixes) == 0 {
		return ""
	}
	parts := make([]string, len(prefixes))
	for i, p := range prefixes {
		parts[i] = p.String()
	}

	return strings.Join(parts, ", ")
}

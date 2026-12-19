// Package cover computes exact CIDR covers.
package cover

import (
	"net/netip"
	"sort"
)

// Aggregate merges adjacent and overlapping prefixes into the minimal covering set.
func Aggregate(in []netip.Prefix) []netip.Prefix {
	if len(in) == 0 {
		return in
	}

	for i, p := range in {
		in[i] = p.Masked()
	}
	// CIDRs are nested or disjoint. Removing contained ranges and merging
	// siblings to a fixed point leaves maximal complete subtrees. Each needs
	// at least one CIDR in any exact cover, so the cover is minimal.
	sort.Slice(in, func(i, j int) bool {
		cmp := in[i].Addr().Compare(in[j].Addr())
		if cmp != 0 {
			return cmp < 0
		}

		return in[i].Bits() < in[j].Bits()
	})

	// Allocate a fresh slice rather than aliasing in[:0] — the alias would
	// "work" today because deduplication only shrinks, but it's a footgun.
	deduped := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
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
				i += 2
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

// CanMerge reports whether two disjoint prefixes are siblings.
func CanMerge(a, b netip.Prefix) bool {
	if a.Bits() != b.Bits() || a.Bits() == 0 || a.Addr().Is4() != b.Addr().Is4() {
		return false
	}
	parentA := netip.PrefixFrom(a.Addr(), a.Bits()-1).Masked()
	parentB := netip.PrefixFrom(b.Addr(), b.Bits()-1).Masked()

	return parentA == parentB && parentA.Contains(a.Addr()) && parentA.Contains(b.Addr())
}

// Package cover computes exact CIDR covers.
package cover

import (
	"cmp"
	"net/netip"
	"slices"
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

	// CIDRs are nested or disjoint. Removing contained ranges and merging
	// siblings to a fixed point leaves maximal complete subtrees. Each needs
	// at least one CIDR in any exact cover, so the cover is minimal.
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

	const siblingStep = 2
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

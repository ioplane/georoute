package cover

import (
	"encoding/json"
	"fmt"
	"math/big"
	"net/netip"

	"github.com/ioplane/georoute/internal/manifest"
)

// Changes describes exact address-set membership changes independent of CIDR partitioning.
type Changes struct {
	PolicyChurn      *big.Int
	UnchangedCount   *big.Int
	PrevAddrCount    *big.Int
	NextAddrCount    *big.Int
	AddedAddrCount   *big.Int
	RemovedAddrCount *big.Int
	DropRatio        *big.Rat
	Added            []netip.Prefix
	Removed          []netip.Prefix
}

func addressCount(ps []netip.Prefix) *big.Int {
	total := new(big.Int)
	var size big.Int
	for _, p := range ps {
		hostBits := max(0, p.Addr().BitLen()-p.Bits())
		size.SetInt64(1)
		total.Add(total, size.Lsh(&size, uint(hostBits)))
	}

	return total
}

// Diff computes exact address-set additions, removals, counts, and drop ratio
// without mutating prev or next.
func Diff(prev, next []netip.Prefix) (Changes, error) {
	a, err := CanonicalInput(prev)
	if err != nil {
		return Changes{}, err
	}
	b, err := CanonicalInput(next)
	if err != nil {
		return Changes{}, err
	}
	added := Difference(b, a)
	removed := Difference(a, b)
	if len(added) > 0 {
		if err := VerifyMinimalCover(added, a); err != nil {
			return Changes{}, err
		}
	}
	if len(removed) > 0 {
		if err := VerifyMinimalCover(removed, b); err != nil {
			return Changes{}, err
		}
	}
	d := Changes{
		Added:            added,
		Removed:          removed,
		PrevAddrCount:    addressCount(a),
		NextAddrCount:    addressCount(b),
		AddedAddrCount:   addressCount(added),
		RemovedAddrCount: addressCount(removed),
		DropRatio:        new(big.Rat),
	}

	return finishChanges(d)
}

func finishChanges(d Changes) (Changes, error) {
	d.UnchangedCount = new(big.Int).Sub(d.PrevAddrCount, d.RemovedAddrCount)
	unchangedFromNext := new(big.Int).Sub(d.NextAddrCount, d.AddedAddrCount)
	if d.UnchangedCount.Sign() < 0 || d.UnchangedCount.Cmp(unchangedFromNext) != 0 {
		return Changes{}, fmt.Errorf("%w: set cardinality conservation violated", ErrOracleMismatch)
	}
	if d.PrevAddrCount.Sign() != 0 {
		d.DropRatio.SetFrac(d.RemovedAddrCount, d.PrevAddrCount)
	}

	return d, nil
}

// CanonicalJSON renders Changes as RFC 8785 JCS canonical JSON.
func (d Changes) CanonicalJSON() ([]byte, error) {
	fields := map[string]any{
		"added":              d.Added,
		"removed":            d.Removed,
		"unchanged_count":    d.UnchangedCount.String(),
		"prev_addr_count":    d.PrevAddrCount.String(),
		"next_addr_count":    d.NextAddrCount.String(),
		"added_addr_count":   d.AddedAddrCount.String(),
		"removed_addr_count": d.RemovedAddrCount.String(),
		"drop_ratio":         d.DropRatio.String(),
	}
	if d.PolicyChurn != nil {
		fields["policy_churn"] = d.PolicyChurn.String()
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return nil, fmt.Errorf("encode changes: %w", err)
	}
	data, err := manifest.Canonical(raw)
	if err != nil {
		return nil, fmt.Errorf("canonical changes: %w", err)
	}

	return data, nil
}

package main

import (
	"encoding/json"
	"fmt"
	"math/big"
	"net/netip"
	"regexp"

	"github.com/ioplane/georoute/internal/manifest"
)

// Changes describes address membership, independent of input partitioning.
type Changes struct {
	UnchangedCount, PrevAddrCount, NextAddrCount, AddedAddrCount, RemovedAddrCount *big.Int
	DropRatio                                                                      *big.Rat
	Added, Removed                                                                 []netip.Prefix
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

// Diff computes both exact set differences without modifying either input.
func Diff(prev, next []netip.Prefix) (Changes, error) {
	a, err := canonicalInput(prev)
	if err != nil {
		return Changes{}, err
	}
	b, err := canonicalInput(next)
	if err != nil {
		return Changes{}, err
	}
	added, removed := difference(b, a), difference(a, b)
	// The empty set has a unique empty cover. Feed validation requires nonempty input.
	if len(added) > 0 {
		err = VerifyMinimalCover(added, a)
		if err != nil {
			return Changes{}, err
		}
	}
	if len(removed) > 0 {
		err = VerifyMinimalCover(removed, b)
		if err != nil {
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
	d.UnchangedCount = new(big.Int).Sub(d.PrevAddrCount, d.RemovedAddrCount)
	if d.PrevAddrCount.Sign() != 0 {
		d.DropRatio.SetFrac(d.RemovedAddrCount, d.PrevAddrCount)
	}

	return d, nil
}

func (d Changes) canonical() ([]byte, error) {
	raw, err := json.Marshal(map[string]any{
		"added":              d.Added,
		"removed":            d.Removed,
		"unchanged_count":    d.UnchangedCount.String(),
		"prev_addr_count":    d.PrevAddrCount.String(),
		"next_addr_count":    d.NextAddrCount.String(),
		"added_addr_count":   d.AddedAddrCount.String(),
		"removed_addr_count": d.RemovedAddrCount.String(),
		"drop_ratio":         d.DropRatio.String(),
	})
	if err != nil {
		return nil, fmt.Errorf("encode changes: %w", err)
	}
	data, err := manifest.Canonical(raw)
	if err != nil {
		return nil, fmt.Errorf("canonical changes: %w", err)
	}

	return data, nil
}

var fraction = regexp.MustCompile(`^(0|[1-9][0-9]*)/[1-9][0-9]*$`)

func (f *cliFlags) runDiff() error {
	var limit big.Rat
	if f.maxDrop != "" {
		if !fraction.MatchString(f.maxDrop) {
			return fmt.Errorf("%w: expected num/den", errFeed)
		}
		if _, ok := limit.SetString(f.maxDrop); !ok || limit.Num().Cmp(limit.Denom()) > 0 {
			return fmt.Errorf("%w: invalid drop limit", errFeed)
		}
	}
	prev, err := readCIDRs(f.diffPrev)
	if err != nil {
		return err
	}
	next, err := readCIDRs(f.diffNext)
	if err != nil {
		return err
	}
	d, err := Diff(prev, next)
	if err != nil {
		return err
	}
	data, err := d.canonical()
	if err != nil {
		return err
	}
	err = writeTargetOutput("-", string(data))
	if err != nil {
		return err
	}
	if f.maxDrop != "" && d.DropRatio.Cmp(&limit) > 0 {
		return fmt.Errorf("%w: drop ratio %s exceeds %s", errFeed, d.DropRatio, &limit)
	}

	return nil
}

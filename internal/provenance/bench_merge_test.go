package provenance

import (
	"fmt"
	"net/netip"
	"testing"
)

func BenchmarkVerifySweepOracleScaling(b *testing.B) {
	for _, dfz := range []bool{false, true} {
		for _, n := range []int{1_000, 5_000, 10_000, 25_000, 100_000} {
			b.Run(fmt.Sprintf("dfz=%t/%dk", dfz, n/1000), func(b *testing.B) {
				oracle := scalingOracle(n, dfz)
				b.ReportAllocs()
				for b.Loop() {
					if err := verifySweepOracle(oracle); err != nil {
						b.Fatal(err)
					}
				}
				b.ReportMetric(float64(n), "intervals/op")
			})
		}
	}
}

func scalingOracle(n int, dfz bool) sweepOracle {
	// Use three counter bytes and leave a gap after each prefix.
	out := make([]netip.Prefix, n)
	intervals := make([]sweepInterval, n)
	for i := range n {
		addr := netip.AddrFrom16([16]byte{0x20, 1, 0x0d, 0xb8, byte(i >> 16), byte(i >> 8), byte(i), 1})
		out[i] = netip.PrefixFrom(addr, 64)
		start, end := prefixBounds(out[i])
		intervals[i] = sweepInterval{
			country: "UZ", policy: Policy201, start: start, end: end,
			rank: rankIPInfo, sourceBits: 64,
		}
	}
	o := sweepOracle{
		byPolicy: map[Policy][]netip.Prefix{Policy201: out}, targetCountry: "UZ", intervals: intervals,
		out: out, requireDFZ: dfz,
	}
	if dfz {
		o.dfz = out
	}

	return o
}

func TestOracleScanAllocations(t *testing.T) {
	// AllocsPerRun requires a sequential test. Only index construction may allocate.
	for _, dfz := range []bool{false, true} {
		o := scalingOracle(100, dfz)
		index := newOracleIndex(o.intervals)
		allocs := testing.AllocsPerRun(10, func() {
			clear(index.tree)
			if !o.validCovers() {
				t.Fatal("invalid oracle covers")
			}
			if err := o.scan(index); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("dfz=%t: got %v allocations per scan, want zero", dfz, allocs)
		}
	}
}

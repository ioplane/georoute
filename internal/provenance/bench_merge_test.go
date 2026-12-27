package provenance

import (
	"fmt"
	"net/netip"
	"testing"
)

func BenchmarkVerifySweepOracleScaling(b *testing.B) {
	for _, n := range []int{1_000, 5_000, 10_000, 25_000} {
		b.Run(fmt.Sprintf("%dk", n/1000), func(b *testing.B) {
			// Leave a gap after each prefix so aggregation cannot hide output probes.
			out := make([]netip.Prefix, n)
			intervals := make([]sweepInterval, n)
			for i := range n {
				addr := netip.AddrFrom16([16]byte{0x20, 1, 0x0d, 0xb8, byte(i >> 8), byte(i), 0, 1})
				out[i] = netip.PrefixFrom(addr, 64)
				start, end := prefixBounds(out[i])
				intervals[i] = sweepInterval{
					country: "UZ", policy: Policy201, start: start, end: end,
					rank: rankIPInfo, sourceBits: 64,
				}
			}

			oracle := sweepOracle{
				byPolicy: map[Policy][]netip.Prefix{Policy201: out}, targetCountry: "UZ", intervals: intervals, out: out,
			}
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

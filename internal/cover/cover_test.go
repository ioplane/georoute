package cover

import (
	"net/netip"
	"slices"
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestAggregateAndCanMergeInvariants(t *testing.T) {
	t.Parallel()
	p := netip.MustParsePrefix
	in := []netip.Prefix{
		p("2001:db8::/32"),
		p("192.0.2.128/25"),
		p("192.0.2.64/26"),
		p("192.0.2.0/26"),
		p("192.0.2.1/27"), // unmasked input: caller slice must not be mutated
	}
	origCopy := slices.Clone(in)
	got := Aggregate(in)
	want := []netip.Prefix{p("192.0.2.0/24"), p("2001:db8::/32")}
	if !slices.Equal(got, want) || len(Aggregate(nil)) != 0 {
		t.Fatalf("cover: got %v, want %v", got, want)
	}
	if !slices.Equal(in, origCopy) {
		t.Fatalf("Aggregate mutated input slice: got %v, want %v", in, origCopy)
	}

	// Identical prefixes are NOT disjoint siblings and must never return CanMerge == true.
	if CanMerge(p("192.0.2.0/25"), p("192.0.2.0/25")) {
		t.Fatal("CanMerge returned true for identical prefix")
	}
	if CanMerge(p("192.0.2.1/25"), p("192.0.2.2/25")) {
		t.Fatal("CanMerge returned true for unmasked aliases of the same prefix")
	}
	if !CanMerge(p("192.0.2.0/25"), p("192.0.2.128/25")) {
		t.Fatal("CanMerge returned false for adjacent sibling prefixes")
	}
}

func FuzzAggregateIdempotentAndMinimal(f *testing.F) {
	f.Add([]byte{0, 25, 128, 25, 0, 26})
	f.Fuzz(func(t *testing.T, raw []byte) {
		var in []netip.Prefix
		for i := 0; i+1 < len(raw) && len(in) < 32; i += 2 {
			addr := netip.AddrFrom4([4]byte{198, 51, 100, raw[i]})
			bits := 24 + int(raw[i+1]%9)
			in = append(in, netip.PrefixFrom(addr, bits))
		}
		got := Aggregate(in)
		if !slices.Equal(got, Aggregate(slices.Clone(got))) {
			t.Fatalf("Aggregate not idempotent: %v", got)
		}
		for i, p := range got {
			if p != p.Masked() {
				t.Fatalf("unmasked output: %v", p)
			}
			if i > 0 && (got[i-1].Overlaps(p) || CanMerge(got[i-1], p) || !got[i-1].Addr().Less(p.Addr())) {
				t.Fatalf("non-minimal or unsorted pair: %v, %v", got[i-1], p)
			}
		}
	})
}

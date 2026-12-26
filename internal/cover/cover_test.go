package cover

import (
	"net/netip"
	"slices"
	"strings"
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
		p("192.0.2.1/27"),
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

func TestDiffAndSubtractAndVerifyFamily(t *testing.T) {
	t.Parallel()
	p := netip.MustParsePrefix

	out, err := SubtractAndVerifyFamily(
		[]netip.Prefix{p("192.0.2.0/24")},
		[]netip.Prefix{p("192.0.2.0/26"), p("192.0.2.192/26")},
	)
	if err != nil {
		t.Fatalf("SubtractAndVerifyFamily failed: %v", err)
	}
	want := []netip.Prefix{p("192.0.2.64/26"), p("192.0.2.128/26")}
	if !slices.Equal(out, want) {
		t.Fatalf("SubtractAndVerifyFamily = %v, want %v", out, want)
	}

	changes, err := Diff([]netip.Prefix{p("192.0.2.0/24")}, []netip.Prefix{p("192.0.2.0/25"), p("198.51.100.0/25")})
	if err != nil {
		t.Fatalf("Diff failed: %v", err)
	}
	if changes.DropRatio.String() != "1/2" {
		t.Fatalf("DropRatio = %s, want 1/2", changes.DropRatio.String())
	}
	canon, err := changes.CanonicalJSON()
	if err != nil || !strings.Contains(string(canon), `"drop_ratio":"1/2"`) {
		t.Fatalf("CanonicalJSON = %s, err=%v", string(canon), err)
	}

	add, del := PrefixDiff([]netip.Prefix{p("192.0.2.0/24")}, []netip.Prefix{p("198.51.100.0/24")})
	if !slices.Equal(add, []netip.Prefix{p("198.51.100.0/24")}) || !slices.Equal(del, []netip.Prefix{p("192.0.2.0/24")}) {
		t.Fatalf("PrefixDiff add=%v del=%v", add, del)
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

func FuzzDifferenceAndMinimalCover(f *testing.F) {
	f.Add([]byte{0, 24, 1, 25}, []byte{0, 26})
	f.Add([]byte{192, 16, 128, 17}, []byte{192, 18})
	f.Add([]byte{10, 8, 10, 24}, []byte{10, 16})

	f.Fuzz(func(t *testing.T, rawSrc, rawCuts []byte) {
		src := decodeFuzzIPv4Prefixes(rawSrc)
		cuts := decodeFuzzIPv4Prefixes(rawCuts)
		if len(src) == 0 {
			return
		}
		out, err := SubtractAndVerifyFamily(src, cuts)
		if err != nil {
			return
		}
		for _, p := range out {
			if !p.IsValid() || p != p.Masked() || p.Bits() == 0 {
				t.Fatalf("non-canonical or zero-length output prefix: %v", p)
			}
		}
	})
}

func decodeFuzzIPv4Prefixes(raw []byte) []netip.Prefix {
	const maxItems = 16
	var out []netip.Prefix
	for i := 0; i+1 < len(raw) && len(out) < maxItems; i += 2 {
		addr := netip.AddrFrom4([4]byte{192, 0, 2, raw[i]})
		bits := 24 + int(raw[i+1]%9)
		out = append(out, netip.PrefixFrom(addr, bits).Masked())
	}

	return out
}

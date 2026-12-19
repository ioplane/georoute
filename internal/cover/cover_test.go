package cover

import (
	"net/netip"
	"slices"
	"testing"
)

func TestAggregate(t *testing.T) {
	p := netip.MustParsePrefix
	in := []netip.Prefix{p("2001:db8::/32"), p("192.0.2.128/25"), p("192.0.2.64/26"), p("192.0.2.0/26"), p("192.0.2.0/27")}
	got := Aggregate(in)
	want := []netip.Prefix{p("192.0.2.0/24"), p("2001:db8::/32")}
	if !slices.Equal(got, want) || len(Aggregate(nil)) != 0 {
		t.Fatalf("cover: %v", got)
	}
}

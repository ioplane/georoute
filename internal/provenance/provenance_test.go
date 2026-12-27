package provenance

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestAuthorityPrecedenceAndCarveOut(t *testing.T) {
	t.Parallel()

	// RIR assigns 198.51.100.0/24 to RU, while higher-authority RFC 8805 geofeed
	// relocates 198.51.100.0/26 to DE and operator_override forces 198.51.100.0/28 back to RU.
	obs := []Observation{
		{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Source: SourceRIR, Country: "RU", Policy: Policy201},
		{Prefix: netip.MustParsePrefix("198.51.100.0/26"), Source: SourceGeofeed, Country: "DE", Policy: Policy201},
		{Prefix: netip.MustParsePrefix("198.51.100.0/28"), Source: SourceOperatorOverride, Country: "RU", Policy: Policy201},
	}

	res, err := Merge(obs, MergeOptions{TargetCountry: "RU"})
	if err != nil {
		t.Fatalf("Merge failed: %v", err)
	}

	want := []netip.Prefix{
		netip.MustParsePrefix("198.51.100.0/28"),
		netip.MustParsePrefix("198.51.100.64/26"),
		netip.MustParsePrefix("198.51.100.128/25"),
	}
	if !slices.Equal(res.IPv4, want) {
		t.Fatalf("IPv4 cover = %v, want %v", res.IPv4, want)
	}
}

func TestAssociativityAndCommutativity(t *testing.T) {
	t.Parallel()

	a := Observation{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Source: SourceDBIP, Country: "UZ", Policy: Policy201}
	b := Observation{Prefix: netip.MustParsePrefix("192.0.2.0/25"), Source: SourceIPInfo, Country: "KZ", Policy: Policy201}
	c := Observation{Prefix: netip.MustParsePrefix("192.0.2.64/26"), Source: SourceIPLocate, Country: "UZ", Policy: Policy202}
	d := Observation{Prefix: netip.MustParsePrefix("192.0.2.192/26"), Source: SourceIP2Proxy, Policy: PolicyBlock}

	perms := [][]Observation{
		{a, b, c, d},
		{d, c, b, a},
		{b, d, a, c},
		{c, a, d, b},
	}

	var baseline []netip.Prefix
	for idx, perm := range perms {
		res, err := Merge(perm, MergeOptions{TargetCountry: "UZ"})
		if err != nil {
			t.Fatalf("perm %d failed: %v", idx, err)
		}
		if idx == 0 {
			baseline = res.IPv4

			continue
		}
		if !slices.Equal(res.IPv4, baseline) {
			t.Fatalf("perm %d yielded %v, want %v", idx, res.IPv4, baseline)
		}
	}
}

func TestRPKIFilteringAndAS0Disavowal(t *testing.T) {
	t.Parallel()

	vrpJSON := `{
		"roas": [
			{"asn": "AS64496", "prefix": "192.0.2.0/24", "maxLength": 24, "ta": "ripe"},
			{"asn": 0, "prefix": "203.0.113.128/25", "maxLength": 25, "ta": "ripe"}
		]
	}`
	vrpTable, err := ParseVRPJSON(strings.NewReader(vrpJSON))
	if err != nil {
		t.Fatalf("ParseVRPJSON: %v", err)
	}

	if got := vrpTable.Validate(netip.MustParsePrefix("192.0.2.0/24"), 64496); got != RPKIValid {
		t.Fatalf("expected RPKIValid, got %v", got)
	}
	if got := vrpTable.Validate(netip.MustParsePrefix("192.0.2.0/25"), 64496); got != RPKIInvalid {
		t.Fatalf("expected RPKIInvalid on maxLength violation, got %v", got)
	}
	if got := vrpTable.Validate(netip.MustParsePrefix("192.0.2.0/24"), 64497); got != RPKIInvalid {
		t.Fatalf("expected RPKIInvalid on ASN hijack, got %v", got)
	}

	obs := []Observation{
		// Hijacked origin AS64497 -> dropped by RejectRPKIInvalid.
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Source: SourceBGPRPKI, Country: "UZ", OriginASN: 64497},
		// Valid route, partially covered by AS0 disavowal 203.0.113.128/25.
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Source: SourceRIR, Country: "UZ"},
	}

	res, err := Merge(obs, MergeOptions{
		TargetCountry:     "UZ",
		VRPs:              vrpTable,
		RejectRPKIInvalid: true,
	})
	if err != nil {
		t.Fatalf("Merge with RPKI failed: %v", err)
	}
	if res.RPKIDropped != 1 {
		t.Fatalf("RPKIDropped = %d, want 1", res.RPKIDropped)
	}
	want := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/25")}
	if !slices.Equal(res.IPv4, want) {
		t.Fatalf("IPv4 = %v, want %v", res.IPv4, want)
	}
}

func TestProviderClassificationAndDFZIntersection(t *testing.T) {
	t.Parallel()

	if got := ClassifyProvider("Mullvad VPN AB", "MULLVAD", "mullvad.net"); got != ProviderVPN {
		t.Fatalf("Mullvad classified as %s, want vpn", got)
	}
	if got := ClassifyProvider("Cloudflare, Inc.", "CLOUDFLARE", "cloudflare.com"); got != ProviderCDN {
		t.Fatalf("Cloudflare classified as %s, want cdn", got)
	}
	if got := ClassifyProvider("Uzbektelecom JSC", "UZTELECOM", "uztelecom.uz"); got != ProviderISP {
		t.Fatalf("Uztelecom classified as %s, want isp", got)
	}

	obs := []Observation{
		{
			Prefix:   netip.MustParsePrefix("198.51.100.0/24"),
			Source:   SourceIPInfo,
			Country:  "UZ",
			Provider: ProviderISP,
		},
		{
			Prefix:   netip.MustParsePrefix("203.0.113.0/24"),
			Source:   SourceIPInfo,
			Country:  "UZ",
			Provider: ProviderVPN,
		},
	}

	res, err := Merge(obs, MergeOptions{
		TargetCountry:          "UZ",
		ExcludedProviderTypes:  map[ProviderType]bool{ProviderVPN: true},
		DFZAnnounced:           []DFZRoute{{Prefix: netip.MustParsePrefix("198.51.100.0/25"), OriginASN: 64496}},
		RequireDFZAnnounced:    true,
		AssignPolicyByProvider: true,
	})
	if err != nil {
		t.Fatalf("Merge failed: %v", err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/25")}
	if !slices.Equal(res.IPv4, want) {
		t.Fatalf("IPv4 = %v, want %v", res.IPv4, want)
	}
}

func TestDFZOriginValidation(t *testing.T) {
	t.Parallel()
	p := netip.MustParsePrefix("192.0.2.0/24")
	other := netip.MustParsePrefix("198.51.100.0/24")
	vrps, err := NewVRPTable([]VRP{{Prefix: p, ASN: 64496, MaxLength: 24}})
	if err != nil {
		t.Fatal(err)
	}
	valid := DFZRoute{Prefix: p, OriginASN: 64496}
	invalid := DFZRoute{Prefix: p, OriginASN: 64497}
	zero := DFZRoute{Prefix: p}
	obs := []Observation{
		{Prefix: p, Source: SourceDBIP, Country: "UZ"},
		{Prefix: other, Source: SourceDBIP, Country: "UZ"},
	}
	for _, tc := range []struct {
		name   string
		routes []DFZRoute
		want   []netip.Prefix
		reject bool
	}{
		{"empty", nil, nil, true},
		{"invalid only", []DFZRoute{invalid}, nil, true},
		{"invalid and AS0", []DFZRoute{invalid, zero}, nil, true},
		{"valid then invalid", []DFZRoute{valid, invalid}, []netip.Prefix{p}, true},
		{"invalid then valid", []DFZRoute{invalid, valid}, []netip.Prefix{p}, true},
		{"not found", []DFZRoute{{Prefix: other, OriginASN: 65536}}, []netip.Prefix{other}, true},
		{"AS0", []DFZRoute{zero}, nil, false},
		{"AS0 not found", []DFZRoute{{Prefix: other}}, nil, true},
		{"reserved 16-bit", []DFZRoute{{Prefix: p, OriginASN: uint32(^uint16(0))}}, nil, false},
		{"reserved 32-bit", []DFZRoute{{Prefix: p, OriginASN: ^uint32(0)}}, nil, false},
		{"validation off", []DFZRoute{invalid}, []netip.Prefix{p}, false},
		{"over maxLength before aggregation", []DFZRoute{
			{Prefix: netip.MustParsePrefix("192.0.2.0/25"), OriginASN: 64496},
			{Prefix: netip.MustParsePrefix("192.0.2.128/25"), OriginASN: 64496},
		}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var trace []bool
			res, mergeErr := Merge(obs, MergeOptions{
				TargetCountry: "UZ", RequireDFZAnnounced: true, DFZAnnounced: tc.routes,
				VRPs: vrps, RejectRPKIInvalid: tc.reject,
				TraceOracle: func(start bool) { trace = append(trace, start) },
			})
			if mergeErr != nil || !slices.Equal(res.IPv4, tc.want) || !slices.Equal(res.ByPolicyV4[Policy201], tc.want) {
				t.Fatalf("got %+v, %v, want %v", res, mergeErr, tc.want)
			}
			if !slices.Equal(trace, []bool{true, false}) {
				t.Fatalf("oracle trace: %v", trace)
			}
		})
	}
}

func TestDFZInvalidPrefixDiscardsMerge(t *testing.T) {
	t.Parallel()
	p := netip.MustParsePrefix("192.0.2.0/24")
	res, err := Merge([]Observation{{Prefix: p, Source: SourceRIR, Country: "UZ"}}, MergeOptions{
		TargetCountry: "UZ", RequireDFZAnnounced: true,
		DFZAnnounced: []DFZRoute{{Prefix: p, OriginASN: 64496}, {Prefix: netip.MustParsePrefix("192.0.2.1/24")}},
	})
	if !errors.Is(err, ErrInvalidObservation) || res.IPv4 != nil || res.ByPolicyV4 != nil {
		t.Fatalf("noncanonical DFZ route produced %+v, %v", res, err)
	}
}

func TestDFZPolicyBoundaries(t *testing.T) {
	t.Parallel()
	parent := netip.MustParsePrefix("2001:db8::/48")
	first := netip.MustParsePrefix("2001:db8::/50")
	second := netip.MustParsePrefix("2001:db8:0:4000::/50")
	third := netip.MustParsePrefix("2001:db8:0:8000::/50")
	block := netip.MustParsePrefix("2001:db8:0:9000::/52")
	obs := []Observation{
		{Prefix: parent, Source: SourceRIR, Country: "UZ"},
		{Prefix: second, Source: SourceGeofeed, Country: "UZ", Policy: Policy202},
		{Prefix: third, Source: SourceGeofeed, Country: "UZ", Policy: Policy203},
		{Prefix: block, Source: SourceIP2Proxy, Policy: PolicyBlock},
	}
	left := netip.MustParsePrefix("2001:db8::/49")
	right := netip.MustParsePrefix("2001:db8:0:8000::/51")
	res, err := Merge(obs, MergeOptions{
		TargetCountry: "UZ", RequireDFZAnnounced: true,
		DFZAnnounced: []DFZRoute{{Prefix: left, OriginASN: 64496}, {Prefix: right, OriginASN: 65536}},
	})
	last := netip.MustParsePrefix("2001:db8:0:8000::/52")
	if err != nil || !slices.Equal(res.IPv6, []netip.Prefix{left, last}) || len(res.ByPolicyV6) != 3 {
		t.Fatalf("unexpected DFZ intersection: %+v, %v", res, err)
	}
	for pol, want := range map[Policy]netip.Prefix{Policy201: first, Policy202: second, Policy203: last} {
		if !slices.Equal(res.ByPolicyV6[pol], []netip.Prefix{want}) {
			t.Fatalf("policy %s: got %v, want %v", pol, res.ByPolicyV6[pol], want)
		}
	}
}

func TestDFZOracleDetectsMissingAndExtraCoverage(t *testing.T) {
	t.Parallel()
	parent := netip.MustParsePrefix("203.0.113.0/24")
	inside := netip.MustParsePrefix("203.0.113.64/26")
	start, end := prefixBounds(parent)
	whole := []netip.Prefix{parent}
	part := []netip.Prefix{inside}
	for _, tc := range []struct {
		byPolicy map[Policy][]netip.Prefix
		name     string
		dfz      []netip.Prefix
		out      []netip.Prefix
	}{
		{nil, "missing interior DFZ island", part, nil},
		{map[Policy][]netip.Prefix{Policy201: whole}, "outside DFZ", part, whole},
		{map[Policy][]netip.Prefix{Policy202: part}, "wrong policy", part, part},
		{map[Policy][]netip.Prefix{Policy201: whole, Policy203: part}, "overlapping policies", whole, whole},
		{map[Policy][]netip.Prefix{PolicyBlock: part}, "published block", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := verifySweepOracle(sweepOracle{
				intervals: []sweepInterval{{start: start, end: end, country: "UZ", policy: Policy201}},
				byPolicy:  tc.byPolicy, targetCountry: "UZ", out: tc.out, dfz: tc.dfz, is4: true, requireDFZ: true,
			})
			if !errors.Is(err, ErrOracleMismatch) {
				t.Fatalf("expected oracle mismatch, got %v", err)
			}
		})
	}
}

func TestIPv6SweepAndSpecialUseExclusion(t *testing.T) {
	t.Parallel()

	obs := []Observation{
		{Prefix: netip.MustParsePrefix("2001:db8:10::/48"), Source: SourceRIR, Country: "RU"},
		{Prefix: netip.MustParsePrefix("2001:db8:10::/49"), Source: SourceGeofeed, Policy: PolicyIgnore},
		{Prefix: netip.MustParsePrefix("fc00::/48"), Source: SourceIPLocate, Country: "RU"},
	}

	res, err := Merge(obs, MergeOptions{
		TargetCountry:     "RU",
		ExcludeSpecialUse: true,
		StrictIPv6Global:  true,
	})
	if err != nil {
		t.Fatalf("Merge IPv6 failed: %v", err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("2001:db8:10:8000::/49")}
	if !slices.Equal(res.IPv6, want) {
		t.Fatalf("IPv6 = %v, want %v", res.IPv6, want)
	}
}

func TestRejectReservedTargetCountries(t *testing.T) {
	t.Parallel()

	obs := []Observation{
		{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Source: SourceRIR, Country: SyntheticForeignCountry},
	}
	for _, reserved := range []string{"", "OT", "ot", "ZZ", "zz", "U1", "USA"} {
		if _, err := ValidateTargetCountry(reserved); err == nil {
			t.Fatalf("ValidateTargetCountry(%q) succeeded, want error", reserved)
		}
		if _, err := Merge(obs, MergeOptions{TargetCountry: reserved}); err == nil {
			t.Fatalf("Merge with TargetCountry=%q succeeded, want fail-closed error", reserved)
		}
	}
}

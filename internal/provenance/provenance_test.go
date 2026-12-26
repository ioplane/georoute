package provenance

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
		DFZAnnounced:           []netip.Prefix{netip.MustParsePrefix("198.51.100.0/25")},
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

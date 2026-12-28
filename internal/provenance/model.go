// Package provenance implements exact 128-bit sweep-line interval merging,
// multi-source authority ranking, provider classification, and RFC 6811 RPKI
// route origin validation without floating-point arithmetic.
package provenance

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Source identifies the upstream authority that produced a prefix observation.
type Source string

// Supported provenance sources ordered by authority rank (lower rank wins).
const (
	SourceOperatorOverride Source = "operator_override"
	SourceIP2Proxy         Source = "ip2location_proxy"
	SourceGeofeed          Source = "rfc8805_geofeed"
	SourceBGPRPKI          Source = "bgp_rpki_irr"
	SourceRIR              Source = "rir_delegated"
	SourceRIPEStat         Source = "ripestat"
	SourceIPInfo           Source = "ipinfo"
	SourceIPLocate         Source = "iplocate"
	SourceDBIP             Source = "dbip_lite"
	SourceIP2Location      Source = "ip2location_lite"
)

const (
	rankOperatorOverride = 10
	rankIP2Proxy         = 15
	rankGeofeed          = 20
	rankBGPRPKI          = 30
	rankRIR              = 40
	rankRIPEStat         = 45
	rankIPInfo           = 50
	rankIPLocate         = 60
	rankDBIP             = 70
	rankIP2Location      = 80
	rankUnknown          = 255
)

// Policy specifies the routing or filtering disposition of an address interval.
type Policy string

// Canonical routing policies compatible with edge/ip-intel and GoBGP feeds.
const (
	Policy201    Policy = "201"
	Policy202    Policy = "202"
	Policy203    Policy = "203"
	PolicyBlock  Policy = "block"
	PolicyIgnore Policy = "ignore"
)

// ProviderType classifies the operational segment of an autonomous system.
type ProviderType string

// Supported provider classifications derived from AS organization metadata.
const (
	ProviderUnknown    ProviderType = "unknown"
	ProviderISP        ProviderType = "isp"
	ProviderMobile     ProviderType = "mobile"
	ProviderEnterprise ProviderType = "enterprise"
	ProviderEducation  ProviderType = "education"
	ProviderHosting    ProviderType = "hosting"
	ProviderCloud      ProviderType = "cloud"
	ProviderCDN        ProviderType = "cdn"
	ProviderVPN        ProviderType = "vpn"
)

var (
	// ErrInvalidObservation reports a malformed prefix, country, source, or policy.
	ErrInvalidObservation = errors.New("invalid provenance observation")
	// ErrOracleMismatch reports a boundary-point verification failure.
	ErrOracleMismatch = errors.New("provenance interval oracle mismatch")
)

// Rank returns the deterministic authority priority (smaller wins).
func (s Source) Rank() uint8 {
	switch s {
	case SourceOperatorOverride:
		return rankOperatorOverride
	case SourceIP2Proxy:
		return rankIP2Proxy
	case SourceGeofeed:
		return rankGeofeed
	case SourceBGPRPKI:
		return rankBGPRPKI
	case SourceRIR:
		return rankRIR
	case SourceRIPEStat:
		return rankRIPEStat
	case SourceIPInfo:
		return rankIPInfo
	case SourceIPLocate:
		return rankIPLocate
	case SourceDBIP:
		return rankDBIP
	case SourceIP2Location:
		return rankIP2Location
	default:
		return rankUnknown
	}
}

// Valid reports whether s is a recognized provenance source.
func (s Source) Valid() bool {
	return s.Rank() != rankUnknown
}

// Routable reports whether p produces an advertised route rather than an exclusion.
func (p Policy) Routable() bool {
	switch p {
	case Policy201, Policy202, Policy203:
		return true
	case PolicyBlock, PolicyIgnore:
		return false
	default:
		return false
	}
}

// Valid reports whether p is one of the five canonical policy values.
func (p Policy) Valid() bool {
	switch p {
	case Policy201, Policy202, Policy203, PolicyBlock, PolicyIgnore:
		return true
	default:
		return false
	}
}

// ParseProviderType validates a provider category token.
func ParseProviderType(raw string) (ProviderType, error) {
	pt := ProviderType(strings.ToLower(strings.TrimSpace(raw)))
	switch pt {
	case ProviderUnknown,
		ProviderISP,
		ProviderMobile,
		ProviderEnterprise,
		ProviderEducation,
		ProviderHosting,
		ProviderCloud,
		ProviderCDN,
		ProviderVPN:
		return pt, nil
	default:
		return "", fmt.Errorf("%w: unknown provider type %q", ErrInvalidObservation, raw)
	}
}

// Observation records one canonical CIDR claim from an upstream source.
type Observation struct {
	Prefix     netip.Prefix
	Source     Source
	Country    string
	Policy     Policy
	Provider   ProviderType
	OriginASN  uint32
	SourceBits uint8

	wasRoutable bool // Before provider policy, for the target envelope.
}

// Normalize validates and canonicalizes an Observation before merging.
func (o Observation) Normalize() (Observation, error) {
	if !o.Prefix.IsValid() || o.Prefix != o.Prefix.Masked() || o.Prefix.Addr().Is4In6() {
		return Observation{}, fmt.Errorf("%w: noncanonical prefix %v", ErrInvalidObservation, o.Prefix)
	}
	if !o.Source.Valid() {
		return Observation{}, fmt.Errorf("%w: unknown source %q", ErrInvalidObservation, o.Source)
	}
	if o.Policy == "" {
		o.Policy = Policy201
	}
	if !o.Policy.Valid() {
		return Observation{}, fmt.Errorf("%w: invalid policy %q", ErrInvalidObservation, o.Policy)
	}
	if o.Policy.Routable() && o.Prefix.Bits() == 0 {
		return Observation{}, fmt.Errorf("%w: default route %s cannot be routable", ErrInvalidObservation, o.Prefix)
	}
	cc, err := normalizeCountry(o.Country, o.Policy.Routable())
	if err != nil {
		return Observation{}, err
	}
	o.Country = cc
	if o.Provider == "" {
		o.Provider = ProviderUnknown
	}
	if _, err := ParseProviderType(string(o.Provider)); err != nil {
		return Observation{}, err
	}
	if o.SourceBits == 0 {
		//nolint:gosec // Prefix.Bits() for valid IPv4/IPv6 is bounded to 0..128.
		o.SourceBits = uint8(o.Prefix.Bits())
	}

	return o, nil
}

const (
	// SyntheticForeignCountry is the internal complement code used when
	// non-target countries are collapsed prior to sweep-line resolution.
	// External configurations and untrusted inputs must never use it as a target.
	SyntheticForeignCountry = "OT"
	// UnallocatedCountry marks unassigned or unknown RIR/GeoIP space.
	UnallocatedCountry = "ZZ"
)

// ValidateTargetCountry normalizes and validates an operator target country,
// rejecting reserved synthetic ("OT") and unallocated ("ZZ") codes.
func ValidateTargetCountry(raw string) (string, error) {
	trimmed := strings.ToUpper(strings.TrimSpace(raw))
	if len(trimmed) != 2 || !isUpperASCII(trimmed[0]) || !isUpperASCII(trimmed[1]) ||
		trimmed == UnallocatedCountry || trimmed == SyntheticForeignCountry {
		return "", fmt.Errorf("%w: invalid target country code %q", ErrInvalidObservation, raw)
	}

	return trimmed, nil
}

func normalizeCountry(raw string, required bool) (string, error) {
	trimmed := strings.ToUpper(strings.TrimSpace(raw))
	if trimmed == "" {
		if required {
			return "", fmt.Errorf("%w: routable observation requires ISO-3166 alpha-2 country", ErrInvalidObservation)
		}

		return "", nil
	}
	if len(trimmed) != 2 || !isUpperASCII(trimmed[0]) || !isUpperASCII(trimmed[1]) || trimmed == UnallocatedCountry {
		return "", fmt.Errorf("%w: invalid country code %q", ErrInvalidObservation, raw)
	}

	return trimmed, nil
}

func isUpperASCII(ch byte) bool {
	return ch >= 'A' && ch <= 'Z'
}

// DFZRoute keeps the announced prefix and its origin together until RPKI validation.
type DFZRoute struct {
	Prefix    netip.Prefix
	OriginASN uint32
}

// ValidDFZASN excludes AS0 and the reserved last ASNs (RFC 7607 and RFC 7300).
func ValidDFZASN(asn uint32) bool {
	const last16 = 1<<16 - 1

	return asn != 0 && asn != last16 && asn != ^uint32(0)
}

// MergeOptions configures multi-source sweep-line resolution for a target country.
type MergeOptions struct {
	VRPs                   *VRPTable
	ExcludedProviderTypes  map[ProviderType]bool
	TraceOracle            func(start bool) // Optional synchronous entry and exit notification per family.
	TargetCountry          string
	AdditionalExclusions   []netip.Prefix
	DFZAnnounced           []DFZRoute
	ExcludeSpecialUse      bool
	ExcludeDocumentation   bool
	StrictIPv6Global       bool
	RequireDFZAnnounced    bool
	RejectRPKIInvalid      bool
	AssignPolicyByProvider bool
}

// MergeResult contains the minimal disjoint IPv4/IPv6 covers and per-policy breakdown.
type MergeResult struct {
	ByPolicyV4     map[Policy][]netip.Prefix
	ByPolicyV6     map[Policy][]netip.Prefix
	SourceCountsV4 map[Source]int
	SourceCountsV6 map[Source]int
	IPv4           []netip.Prefix
	IPv6           []netip.Prefix
	BlockedV4      []netip.Prefix
	BlockedV6      []netip.Prefix
	RPKIDropped    int
}

package iosxe

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// ErrUnsupportedFamily reports an address family without an IOS XE renderer.
var ErrUnsupportedFamily = errors.New("iosxe IPv6 rendering is not supported")

// FamilyState binds an ordered cover to the objects managed for one address family.
type FamilyState struct {
	Prefixes []netip.Prefix
	Target   FamilyTarget
}

// FamilyTarget identifies the routing objects and rendering parameters for one address family.
type FamilyTarget struct {
	PrefixList         string
	RouteMap           string
	StaticNextHop      string
	StaticRouteName    string
	StaticRouteMap     string
	VRFLeakRouteMap    string
	BGPAS              string
	StaticTag          int
	RouteMapSeq        int
	RouteMapDenySeq    int
	VRFLeakRouteMapSeq int
	ReplacePrefixList  bool
}

// DesiredState holds the independent routing targets for each family.
type DesiredState struct {
	IPv4 FamilyState
	IPv6 FamilyState
}

func ipv4Target(cfg Config) FamilyTarget {
	return FamilyTarget{
		PrefixList:         cfg.PrefixList,
		RouteMap:           cfg.RouteMap,
		StaticNextHop:      cfg.StaticNextHop,
		StaticRouteName:    cfg.StaticRouteName,
		StaticRouteMap:     cfg.renderedStaticMap(),
		VRFLeakRouteMap:    cfg.VRFLeakRouteMap,
		BGPAS:              cfg.BGPAS,
		StaticTag:          cfg.StaticTag,
		RouteMapSeq:        cfg.RouteMapSeq,
		RouteMapDenySeq:    cfg.RouteMapDenySeq,
		VRFLeakRouteMapSeq: cfg.VRFLeakRouteMapSeq,
		ReplacePrefixList:  cfg.ReplacePrefixList,
	}
}

// BuildDesiredState snapshots canonical prefixes in sequence order. An empty
// cover must reach the application circuit breaker before publication.
func BuildDesiredState(cfg Config, v4, v6 []netip.Prefix) (DesiredState, error) {
	if err := validatePrefixes(v4, v6); err != nil {
		return DesiredState{}, err
	}

	return DesiredState{IPv4: FamilyState{Target: ipv4Target(cfg), Prefixes: slices.Clone(v4)}}, nil
}

func validatePrefixes(v4, v6 []netip.Prefix) error {
	if len(v6) != 0 {
		return ErrUnsupportedFamily
	}
	for _, p := range v4 {
		if p.Addr().Is6() {
			return ErrUnsupportedFamily
		}
		if !p.IsValid() || p.Bits() == 0 || p != p.Masked() {
			return fmt.Errorf("%w: invalid IPv4 prefix %s", ErrConfig, p)
		}
	}

	return nil
}

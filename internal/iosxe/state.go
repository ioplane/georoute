package iosxe

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/ioplane/georoute/internal/cover"
)

// ErrUnsupportedFamily reports an address family unsupported by the selected mode.
var ErrUnsupportedFamily = errors.New("unsupported iosxe address family")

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

func ipv6Target(cfg Config) FamilyTarget {
	t := ipv4Target(cfg)
	t.PrefixList, t.RouteMap = cfg.PrefixListV6, cfg.RouteMapV6
	t.StaticNextHop, t.StaticRouteName = cfg.StaticNextHopV6, cfg.StaticRouteNameV6
	t.VRFLeakRouteMap = cfg.VRFLeakRouteMapV6
	t.StaticRouteMap = ""
	if cfg.StaticNextHopV6 != "" || cfg.BGPAS != "" {
		t.StaticRouteMap = cfg.StaticRouteMapV6
	}
	return t
}

func (cfg Config) effectiveFamily() string {
	if cfg.Family == "" {
		return cover.FamilyIPv4
	}
	return cfg.Family
}

func (cfg Config) checkFamily() error {
	family := cfg.effectiveFamily()
	if family == cover.FamilyIPv4 ||
		cfg.TargetMode != ModeApply && (family == cover.FamilyIPv6 || family == cover.FamilyAll) {
		return nil
	}
	return fmt.Errorf("%w: %q in %q mode", ErrUnsupportedFamily, family, cfg.TargetMode)
}

// BuildDesiredState snapshots canonical prefixes in sequence order. An empty
// cover must reach the application circuit breaker before publication.
func BuildDesiredState(cfg Config, v4, v6 []netip.Prefix) (DesiredState, error) {
	if err := cfg.validatePrefixes(v4, v6); err != nil {
		return DesiredState{}, err
	}
	return DesiredState{
		IPv4: FamilyState{Target: ipv4Target(cfg), Prefixes: slices.Clone(v4)},
		IPv6: FamilyState{Target: ipv6Target(cfg), Prefixes: slices.Clone(v6)},
	}, nil
}

func (cfg Config) validatePrefixes(v4, v6 []netip.Prefix) error {
	if err := cfg.checkFamily(); err != nil {
		return err
	}
	if cfg.effectiveFamily() == cover.FamilyIPv4 && len(v6) > 0 || cfg.Family == cover.FamilyIPv6 && len(v4) > 0 {
		return ErrUnsupportedFamily
	}
	if cfg.effectiveFamily() != cover.FamilyIPv4 {
		if err := validateObjectSyntax(cfg); err != nil {
			return err
		}
	} else if cfg.RouteMapDenySeq > 0 {
		if err := validateStaticSequence(cfg); err != nil {
			return err
		}
	}
	if err := validateCover(v4, cover.FamilyIPv4); err != nil {
		return err
	}
	return validateCover(v6, cover.FamilyIPv6)
}

func validateCover(ps []netip.Prefix, family string) error {
	if len(ps) > iosxeDenyTailSeq/DefaultSeqStep {
		return fmt.Errorf("%w: too many %s entries", ErrConfig, family)
	}
	for _, p := range ps {
		if !p.IsValid() || p.Bits() == 0 || p != p.Masked() || p.Addr().Is4In6() {
			return fmt.Errorf("%w: invalid %s prefix %s", ErrConfig, family, p)
		}
		if p.Addr().Is4() != (family == cover.FamilyIPv4) {
			return ErrUnsupportedFamily
		}
	}
	if err := cover.RejectZeroLength(cover.Aggregate(ps), family); err != nil {
		return fmt.Errorf("%w: %w", ErrConfig, err)
	}
	return nil
}

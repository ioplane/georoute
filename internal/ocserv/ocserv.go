// Package ocserv renders and verifies exact split-tunnel route profiles.
package ocserv

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/extras"
)

const (
	maxBytes     = 1 << 20
	header       = "# georoute target=ocserv schema=1 country="
	groupPattern = "[a-z0-9][a-z0-9._-]{0,63}"
	route        = "route = "
	noRoute      = "no-route = "
)

var (
	// ErrProfile reports invalid profile input or encoding.
	ErrProfile = errors.New("invalid ocserv profile")
	// ErrBudget reports an exceeded route count or profile size.
	ErrBudget = errors.New("ocserv profile exceeds budget")
	// ErrInvariant reports a failed cover check.
	ErrInvariant = errors.New("ocserv cover invariant failed")
	metadata     = regexp.MustCompile("^" + header + "([A-Z]{2}) group=(" + groupPattern + ") expansion=0$")
	groupName    = regexp.MustCompile("^" + groupPattern + "$")
)

// Config specifies the destination, protected networks and combined family budgets.
type Config struct {
	Country, Group, Family string
	ExcludeFile, MgmtCIDRs string
	MaxRoutes, MaxNoRoutes int
}

// Profile contains the ordered directives for one access group.
type Profile struct {
	Country, Group   string
	Routes, NoRoutes []netip.Prefix
}

// ValidGroup reports whether name is a safe group identifier.
func ValidGroup(name string) bool { return groupName.MatchString(name) }

func (c Config) title() string {
	return header + c.Country + " group=" + c.Group + " expansion=0"
}

// Validate checks the configuration and all file contents before fetching feeds.
func (c Config) Validate() error {
	_, err := c.protected()
	return err
}

func (c Config) protected() ([]netip.Prefix, error) {
	if !metadata.MatchString(c.title()) || c.MaxRoutes <= 0 || c.MaxNoRoutes <= 0 {
		return nil, fmt.Errorf("%w: expected country, group and positive budgets", ErrProfile)
	}
	switch c.Family {
	case cover.FamilyAll, cover.FamilyIPv4, cover.FamilyIPv6:
	default:
		return nil, fmt.Errorf("%w: family %q", ErrProfile, c.Family)
	}
	excluded, err := extras.LoadNonEmptyCanonicalCIDRs(c.ExcludeFile)
	if err != nil {
		return nil, fmt.Errorf("%w: exclude: %w", ErrProfile, err)
	}
	mgmt, err := management(c.MgmtCIDRs)
	if err != nil {
		return nil, fmt.Errorf("%w: management: %w", ErrProfile, err)
	}
	ps := slices.Concat(excluded, mgmt)
	if err = cover.RejectZeroLength(ps, "protected"); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProfile, err)
	}
	return ps, nil
}

func management(value string) ([]netip.Prefix, error) {
	if value == "" {
		return nil, nil
	}
	if strings.HasPrefix(value, "/") {
		ps, err := extras.LoadNonEmptyCanonicalCIDRs(value)
		if err != nil {
			return nil, fmt.Errorf("load management file: %w", err)
		}
		return ps, nil
	}
	if len(value) > extras.MaxFileBytes {
		return nil, ErrBudget
	}
	var ps []netip.Prefix
	for token := range strings.SplitSeq(value, ",") {
		p, err := parseCIDR(token)
		if err != nil {
			return nil, err
		}
		ps = append(ps, p)
	}
	return ps, nil
}

func parseCIDR(raw string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(raw)
	if err != nil || p.Bits() <= 0 || p != p.Masked() || p.Addr().Is4In6() || p.String() != raw {
		return netip.Prefix{}, fmt.Errorf("%w: invalid CIDR %q", ErrProfile, raw)
	}
	return p, nil
}

// Keep the original source blocks even when siblings could form a shorter prefix.
func distinct(ps []netip.Prefix) []netip.Prefix {
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
	out := ps[:0]
	for _, p := range ps {
		if len(out) == 0 || !out[len(out)-1].Contains(p.Addr()) {
			out = append(out, p)
		}
	}
	return out
}

// BuildProfile subtracts protected and blocked addresses and verifies I1 through I4.
func BuildProfile(c Config, source, special, blocked []netip.Prefix) (*Profile, error) {
	protected, err := c.protected()
	if err != nil {
		return nil, err
	}
	for _, ps := range [][]netip.Prefix{source, special, blocked} {
		if err = cover.RejectZeroLength(ps, "ocserv input"); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrProfile, err)
		}
	}
	p := &Profile{Country: c.Country, Group: c.Group}
	p.NoRoutes = distinct(cover.FilterByFamily(append(protected, special...), c.Family))
	cuts := slices.Concat(p.NoRoutes, blocked)
	for _, family := range []string{cover.FamilyIPv4, cover.FamilyIPv6} {
		if c.Family != cover.FamilyAll && c.Family != family {
			continue
		}
		// Verify disjointness and exact conservation with the boundary-point oracle.
		routes, subErr := cover.SubtractAndVerifyFamily(
			cover.FilterByFamily(source, family), cover.FilterByFamily(cuts, family))
		if subErr != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvariant, subErr)
		}
		p.Routes = append(p.Routes, routes...)
	}
	if err = p.check(); err != nil {
		return nil, err
	}
	if len(p.Routes) > c.MaxRoutes || len(p.NoRoutes) > c.MaxNoRoutes {
		return nil, fmt.Errorf("%w: routes %d/%d, no-routes %d/%d", ErrBudget,
			len(p.Routes), c.MaxRoutes, len(p.NoRoutes), c.MaxNoRoutes)
	}
	size := len(c.title()) + 1
	for _, prefix := range p.Routes {
		size += len(route) + len(prefix.String()) + 1
		if size > maxBytes {
			return nil, ErrBudget
		}
	}
	for _, prefix := range p.NoRoutes {
		size += len(noRoute) + len(prefix.String()) + 1
		if size > maxBytes {
			return nil, ErrBudget
		}
	}
	return p, nil
}

func (p *Profile) check() error {
	if err := cover.VerifyMinimalCover(p.Routes, p.NoRoutes); err != nil {
		return fmt.Errorf("%w: %w", ErrInvariant, err)
	}
	if err := cover.RejectZeroLength(cover.Aggregate(p.Routes), "routes"); err != nil {
		return fmt.Errorf("%w: %w", ErrInvariant, err)
	}
	if err := cover.RejectZeroLength(cover.Aggregate(p.NoRoutes), "ocserv no-route"); err != nil {
		return fmt.Errorf("%w: %w", ErrInvariant, err)
	}
	return nil
}

// RenderProfile returns the exact signed bytes and the verified publication cover.
func RenderProfile(c Config, source, special, blocked []netip.Prefix) (string, []netip.Prefix, error) {
	p, err := BuildProfile(c, source, special, blocked)
	if err != nil {
		return "", nil, err
	}
	var b strings.Builder
	b.WriteString(c.title() + "\n")
	for _, prefix := range p.Routes {
		b.WriteString(route + prefix.String() + "\n")
	}
	for _, prefix := range p.NoRoutes {
		b.WriteString(noRoute + prefix.String() + "\n")
	}
	parsed, err := ParseProfile([]byte(b.String()))
	if err != nil {
		return "", nil, fmt.Errorf("self-check: %w", err)
	}
	return b.String(), parsed.Routes, nil
}

// ParseProfile accepts only canonical schema 1 bytes, including the final LF.
func ParseProfile(raw []byte) (*Profile, error) {
	if len(raw) == 0 || len(raw) > maxBytes || raw[len(raw)-1] != '\n' || !utf8.Valid(raw) {
		return nil, ErrProfile
	}
	title, body, ok := strings.Cut(string(raw[:len(raw)-1]), "\n")
	fields := metadata.FindStringSubmatch(title)
	if !ok || fields == nil {
		return nil, fmt.Errorf("%w: missing header or routes", ErrProfile)
	}
	p := &Profile{Country: fields[1], Group: fields[2]}
	for line := range strings.SplitSeq(body, "\n") {
		if err := p.add(line); err != nil {
			return nil, err
		}
	}
	if err := p.check(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProfile, err)
	}
	return p, nil
}

func (p *Profile) add(line string) error {
	if raw, ok := strings.CutPrefix(line, route); ok && len(p.NoRoutes) == 0 {
		prefix, err := parseCIDR(raw)
		if err != nil {
			return err
		}
		p.Routes = append(p.Routes, prefix)
		return nil
	}
	raw, ok := strings.CutPrefix(line, noRoute)
	if !ok {
		return fmt.Errorf("%w: unexpected directive", ErrProfile)
	}
	prefix, err := parseCIDR(raw)
	if err != nil {
		return err
	}
	if n := len(p.NoRoutes); n > 0 {
		prev := p.NoRoutes[n-1]
		if !prev.Addr().Less(prefix.Addr()) || prev.Overlaps(prefix) {
			return fmt.Errorf("%w: unordered or overlapping no-route %s", ErrProfile, prefix)
		}
	}
	p.NoRoutes = append(p.NoRoutes, prefix)
	return nil
}

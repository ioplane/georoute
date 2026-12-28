package app

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/extras"
	"github.com/ioplane/georoute/internal/iosxe"
)

// The breaker and the renderer must see the same protected cover.
func filterIOSXE(cfg iosxe.Config, c *targetCovers) error {
	cuts, err := iosxeCuts(cfg)
	if err != nil {
		return err
	}
	if cfg.Family == cover.FamilyIPv6 {
		c.v4 = nil
	}
	if !targetSupportsIPv6(TargetIOSXE, cfg.Family) {
		c.v6 = nil
	}
	if len(cuts) == 0 {
		return nil
	}
	v4, err := subtractIOSXE(c.v4, cuts, cover.FamilyIPv4)
	if err != nil {
		return err
	}
	v6, err := subtractIOSXE(c.v6, cuts, cover.FamilyIPv6)
	if err != nil {
		return err
	}
	c.v4, c.v6 = v4, v6
	return nil
}

func subtractIOSXE(src, cuts []netip.Prefix, family string) ([]netip.Prefix, error) {
	blocks := cover.FilterByFamily(cuts, family)
	if err := cover.RejectZeroLength(cover.Aggregate(blocks), "iosxe exclusions"); err != nil {
		return nil, fmt.Errorf("validate exclusions: %w", err)
	}
	result, err := cover.SubtractAndVerifyFamily(src, blocks)
	if err != nil {
		return nil, fmt.Errorf("subtract iosxe %s exclusions: %w", family, err)
	}
	return result, nil
}

func iosxeCuts(cfg iosxe.Config) ([]netip.Prefix, error) {
	var cuts []netip.Prefix
	files := []string{cfg.ExcludeFile}
	if filepath.IsAbs(cfg.MgmtCIDRs) {
		files = append(files, cfg.MgmtCIDRs)
	} else if cfg.MgmtCIDRs != "" {
		if len(cfg.MgmtCIDRs) > extras.MaxFileBytes {
			return nil, fmt.Errorf("%w: management list too large", ErrInvalidStartup)
		}
		for token := range strings.SplitSeq(cfg.MgmtCIDRs, ",") {
			p, err := netip.ParsePrefix(token)
			if err != nil || p.Bits() == 0 || p != p.Masked() || p.Addr().Is4In6() || p.String() != token {
				return nil, fmt.Errorf("%w: invalid --iosxe-mgmt-cidrs entry %q", ErrInvalidStartup, token)
			}
			cuts = append(cuts, p)
		}
	}
	for _, path := range files {
		if path == "" {
			continue
		}
		ps, err := extras.LoadNonEmptyCanonicalCIDRs(path)
		if err != nil {
			return nil, fmt.Errorf("load iosxe exclusions: %w", err)
		}
		cuts = append(cuts, ps...)
	}
	return protectSSHHost(cuts, cfg.SSHHost)
}

func protectSSHHost(cuts []netip.Prefix, host string) ([]netip.Prefix, error) {
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Is4In6() {
			return nil, fmt.Errorf("%w: IPv4-mapped IPv6 address in --iosxe-ssh-host", ErrInvalidStartup)
		}
		addr = addr.WithZone("")
		cuts = append(cuts, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return cuts, nil
}

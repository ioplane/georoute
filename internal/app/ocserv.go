package app

import (
	"flag"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/ocserv"
	"github.com/ioplane/georoute/internal/provenance"
)

const groupFlag = "ocserv-group"

func registerOcserv(fs *flag.FlagSet, f *Flags) {
	fs.StringVar(&f.OcservGroup, groupFlag, "", "ocserv access group")
	fs.StringVar(&f.OcservFamily, "ocserv-family", cover.FamilyAll, "profile families: all|ipv4|ipv6")
	fs.StringVar(&f.OcservExcludeFile, "ocserv-exclude-file", "", "required protected CIDR file")
	fs.StringVar(&f.OcservMgmtCIDRs, "ocserv-mgmt-cidrs", "", "management CIDRs or absolute file path")
	fs.StringVar(&f.OcservMaxRoutes, "ocserv-max-routes", "", "required total route limit")
	fs.StringVar(&f.OcservMaxNoRoutes, "ocserv-max-no-routes", "64", "total no-route limit")
}

func (f *Flags) validateOcservOption(opt *flag.Flag) error {
	verify := f.VerifyFeed != "" || f.VerifyManifest != ""
	switch {
	case f.Target == TargetOcserv && f.TargetMode != "" && f.TargetMode != TargetModeRender:
		return fmt.Errorf("%w: ocserv requires render", ErrInvalidStartup)
	case f.Target == TargetOcserv && incompatibleOcservFlag(opt.Name):
		return fmt.Errorf("%w: --%s is incompatible with ocserv", ErrInvalidStartup, opt.Name)
	case !strings.HasPrefix(opt.Name, "ocserv-"):
		return nil
	case f.Target != TargetOcserv || (verify && opt.Name != groupFlag):
		return fmt.Errorf("%w: unexpected --%s", ErrInvalidStartup, opt.Name)
	case opt.Name != "ocserv-mgmt-cidrs" && opt.Value.String() == "":
		return fmt.Errorf("%w: empty --%s", ErrInvalidStartup, opt.Name)
	}
	return nil
}

func incompatibleOcservFlag(name string) bool {
	switch name {
	case "nft", "reload", "force", "route-map", "marker-prefix", "vtysh-binary":
		return true
	}
	for _, prefix := range []string{"gobgp-", "iosxe-", "frr-", "nft-", "bgp-", "ssh-"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func routeLimit(name, raw string) (int, error) {
	n, err := strconv.ParseUint(raw, 10, strconv.IntSize-1)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("%w: --%s requires a positive decimal integer", ErrInvalidStartup, name)
	}
	return int(n), nil
}

func (f *Flags) ocservConfig() (ocserv.Config, error) {
	if f.TargetMode != TargetModeRender {
		return ocserv.Config{}, fmt.Errorf("%w: ocserv requires render", ErrUnsupportedTargetMode)
	}
	routes, err := routeLimit("ocserv-max-routes", f.OcservMaxRoutes)
	if err != nil {
		return ocserv.Config{}, err
	}
	exclusions, err := routeLimit("ocserv-max-no-routes", f.OcservMaxNoRoutes)
	if err != nil {
		return ocserv.Config{}, err
	}
	return ocserv.Config{
		Country: strings.ToUpper(f.Country), Group: f.OcservGroup, Family: f.OcservFamily,
		ExcludeFile: f.OcservExcludeFile, MgmtCIDRs: f.OcservMgmtCIDRs, MaxRoutes: routes, MaxNoRoutes: exclusions,
	}, nil
}

func renderOcserv(f *Flags, c *targetCovers) (string, error) {
	cfg, err := f.ocservConfig()
	if err != nil {
		return "", err
	}
	v4, v6 := provenance.SpecialUsePrefixes(f.Multi.ExcludeDocumentation, f.Multi.StrictIPv6Global)
	data, ps, err := ocserv.RenderProfile(cfg,
		slices.Concat(c.v4, c.v6), slices.Concat(v4, v6), slices.Concat(c.blockedV4, c.blockedV6))
	c.v4 = cover.FilterByFamily(ps, cover.FamilyIPv4)
	c.v6 = cover.FilterByFamily(ps, cover.FamilyIPv6)
	if err != nil {
		return "", fmt.Errorf("render ocserv: %w", err)
	}
	return data, nil
}

func verifyOcserv(data []byte, country, group string) error {
	profile, err := ocserv.ParseProfile(data)
	if err != nil {
		return fmt.Errorf("verify ocserv: %w", err)
	}
	if country != "" && country != profile.Country || group != "" && group != profile.Group {
		return fmt.Errorf("%w: unexpected country %q or group %q", ocserv.ErrProfile, profile.Country, profile.Group)
	}
	return nil
}

func (f *Flags) validateOcserv() error {
	cfg, err := f.ocservConfig()
	if err != nil {
		return err
	}
	if err = cfg.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidStartup, err)
	}
	return nil
}

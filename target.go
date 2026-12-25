package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	defaultTarget                = "frr"
	defaultTargetMode            = "apply"
	defaultSeqStep               = 10
	defaultRouteMapSeq           = 10
	defaultVRFLeakRouteMapSeq    = 20
	defaultDenySeq               = 9999
	iosxeDenyTailSeq             = 999999
	defaultIOSXEApplyMaxPrefixes = 100
	maxTCPPort                   = 65535
	targetFRR                    = "frr"
	targetFile                   = "file"
	targetGoBGPFeed              = "gobgp-feed"
	targetIOSXE                  = "iosxe"
	targetModeApply              = "apply"
	targetModeRender             = "render"
	targetOutputStdout           = "-"
	iosxePrefixListBase          = "PL-GEOROUTE-%s-V4"
	iosxeRouteMapBase            = "RM-GEOROUTE-%s-OUT"
	iosxeStaticRouteMapBase      = "RM-GEOROUTE-%s-STATIC"
	iosxeStaticRouteNameBase     = "GEOROUTE_%s"
	defaultIOSXESSHPort          = 22
	defaultIOSXESSHTimeout       = 30 * time.Second
)

var (
	errUnsupportedTarget     = errors.New("unsupported target")
	errUnsupportedTargetMode = errors.New("unsupported target mode")
	errApplyPrefixLimit      = errors.New("iosxe apply prefix limit exceeded")
	errIOSXEApplyConfig      = errors.New("iosxe apply configuration incomplete")
	errIOSXEConfig           = errors.New("invalid iosxe configuration")
	iosxeIdentPattern        = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

func renderIOSXEPrefixList(name string, prefixes []netip.Prefix, seqStep int) string {
	if len(prefixes) == 0 {
		return ""
	}
	if seqStep <= 0 {
		seqStep = defaultSeqStep
	}

	var sb strings.Builder
	for i, p := range prefixes {
		_, _ = fmt.Fprintf(&sb, "ip prefix-list %s seq %d permit %s\n", name, (i+1)*seqStep, p.String())
	}
	_, _ = fmt.Fprintf(&sb, "ip prefix-list %s seq %d deny 0.0.0.0/0 le 32\n", name, iosxeDenyTailSeq)

	return strings.TrimRight(sb.String(), "\n")
}

func renderIOSXERouteMap(name, prefixList string, permitSeq, denySeq int) string {
	if name == "" || prefixList == "" {
		return ""
	}
	if permitSeq <= 0 {
		permitSeq = defaultRouteMapSeq
	}
	if denySeq <= 0 {
		denySeq = defaultDenySeq
	}

	return fmt.Sprintf("route-map %s permit %d\n match ip address prefix-list %s\nroute-map %s deny %d",
		name, permitSeq, prefixList, name, denySeq)
}

func renderIOSXERouteMapPermit(name, prefixList string, permitSeq int) string {
	if name == "" || prefixList == "" {
		return ""
	}
	if permitSeq <= 0 {
		permitSeq = defaultVRFLeakRouteMapSeq
	}

	return fmt.Sprintf("route-map %s permit %d\n match ip address prefix-list %s",
		name, permitSeq, prefixList)
}

func renderIOSXEStaticRoutes(prefixes []netip.Prefix, nextHop, routeName string, tag int) string {
	if len(prefixes) == 0 || nextHop == "" {
		return ""
	}

	var sb strings.Builder
	for _, p := range prefixes {
		addr := p.Masked().Addr()
		if !addr.Is4() {
			continue
		}
		_, _ = fmt.Fprintf(&sb, "ip route %s %s %s",
			addr.String(),
			ipv4MaskDotted(p.Bits()),
			nextHop)
		if tag > 0 {
			_, _ = fmt.Fprintf(&sb, " tag %d", tag)
		}
		if routeName != "" {
			_, _ = fmt.Fprintf(&sb, " name %s", routeName)
		}
		_, _ = sb.WriteString("\n")
	}

	return strings.TrimRight(sb.String(), "\n")
}

func renderIOSXERedistributeStatic(routeMap, prefixList string, permitSeq, denySeq int) string {
	return renderIOSXERouteMap(routeMap, prefixList, permitSeq, denySeq)
}

func renderIOSXEBGPRedistributeStatic(asn, routeMap string) string {
	if asn == "" || routeMap == "" {
		return ""
	}

	return fmt.Sprintf(
		"router bgp %s\n address-family ipv4\n  redistribute static route-map %s\n exit-address-family",
		asn,
		routeMap,
	)
}

func ipv4MaskDotted(bits int) string {
	clamped := min(max(0, bits), ipv4Bits)

	return net.IP(net.CIDRMask(clamped, ipv4Bits)).String()
}

func renderIOSXECandidate(f cliFlags, prefixes []netip.Prefix) string {
	staticRouteMap := ""
	if f.iosxeStaticNextHop != "" || f.iosxeBGPAS != "" {
		staticRouteMap = f.iosxeStaticRouteMap
	}
	parts := []string{
		renderIOSXEPrefixList(f.iosxePrefixList, prefixes, defaultSeqStep),
		renderIOSXEStaticRoutes(prefixes, f.iosxeStaticNextHop, f.iosxeStaticRouteName, f.iosxeStaticTag),
		renderIOSXERedistributeStatic(staticRouteMap, f.iosxePrefixList, defaultRouteMapSeq, f.iosxeRouteMapDenySeq),
		renderIOSXERouteMapPermit(f.iosxeVRFLeakRouteMap, f.iosxePrefixList, f.iosxeVRFLeakRouteMapSeq),
		renderIOSXERouteMap(f.iosxeRouteMap, f.iosxePrefixList, f.iosxeRouteMapSeq, f.iosxeRouteMapDenySeq),
		renderIOSXEBGPRedistributeStatic(f.iosxeBGPAS, staticRouteMap),
	}
	if f.iosxeReplacePrefixList && f.iosxePrefixList != "" {
		parts = append([]string{"no ip prefix-list " + f.iosxePrefixList}, parts...)
	}
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part != "" {
			out = append(out, part)
		}
	}

	return strings.Join(out, "\n")
}

func renderPrefixLines(prefixes []netip.Prefix) string {
	if len(prefixes) == 0 {
		return ""
	}

	lines := make([]string, len(prefixes))
	for i, prefix := range prefixes {
		lines[i] = prefix.String()
	}

	return strings.Join(lines, "\n")
}

func validateFRRTargetMode(mode string) error {
	if mode == targetModeApply {
		return nil
	}

	return fmt.Errorf("%w: target %q only supports %q", errUnsupportedTargetMode, targetFRR, targetModeApply)
}

func validateFileTargetMode(mode string) error {
	if mode == targetModeRender {
		return nil
	}

	return fmt.Errorf("%w: target %q only supports %q", errUnsupportedTargetMode, targetFile, targetModeRender)
}

func validateIOSXETargetFlags(f cliFlags) error {
	if f.targetMode != targetModeRender && f.targetMode != targetModeApply {
		return fmt.Errorf("%w: target %q supports %q or %q",
			errUnsupportedTargetMode, targetIOSXE, targetModeRender, targetModeApply)
	}
	err := validateIOSXEObjectSyntax(f)
	if err != nil {
		return err
	}
	if f.targetMode == targetModeApply {
		return validateIOSXEApplyGuard(f, 0)
	}

	return nil
}

func validateIOSXEObjectSyntax(f cliFlags) error {
	if !iosxeIdentPattern.MatchString(f.iosxePrefixList) || !iosxeIdentPattern.MatchString(f.iosxeRouteMap) {
		return fmt.Errorf("%w: invalid prefix-list or route-map name", errIOSXEConfig)
	}
	for _, optionalIdent := range []string{f.iosxeStaticRouteMap, f.iosxeStaticRouteName, f.iosxeVRFLeakRouteMap} {
		if optionalIdent != "" && !iosxeIdentPattern.MatchString(optionalIdent) {
			return fmt.Errorf("%w: invalid IOS XE identifier %q", errIOSXEConfig, optionalIdent)
		}
	}
	if f.iosxeStaticNextHop != "" {
		nh, err := netip.ParseAddr(f.iosxeStaticNextHop)
		if err != nil || !nh.Is4() {
			return fmt.Errorf("%w: --iosxe-static-next-hop %q must be an IPv4 address", errIOSXEConfig, f.iosxeStaticNextHop)
		}
	}
	if f.iosxeBGPAS != "" {
		asn, err := strconv.ParseUint(f.iosxeBGPAS, asnDecimalBase, asnBitSize)
		if err != nil || asn == 0 {
			return fmt.Errorf("%w: --iosxe-bgp-as %q must be a positive 32-bit ASN", errIOSXEConfig, f.iosxeBGPAS)
		}
	}

	return validateIOSXESequences(f)
}

func validateIOSXESequences(f cliFlags) error {
	if f.iosxeRouteMapSeq <= 0 || f.iosxeRouteMapDenySeq <= 0 || f.iosxeRouteMapSeq >= f.iosxeRouteMapDenySeq {
		return fmt.Errorf("%w: route-map permit sequence must be positive and less than deny sequence", errIOSXEConfig)
	}
	if f.iosxeVRFLeakRouteMapSeq <= 0 {
		return fmt.Errorf("%w: --iosxe-vrf-leak-route-map-seq must be positive", errIOSXEConfig)
	}

	return nil
}

func runTarget(ctx context.Context, f cliFlags, logger *slog.Logger, prefixes []netip.Prefix) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("target context: %w", err)
	}

	var candidate string
	switch f.target {
	case targetFile:
		err = validateFileTargetMode(f.targetMode)
		if err != nil {
			return err
		}
		candidate = renderPrefixLines(prefixes)
	case targetGoBGPFeed:
		candidate, err = renderGoBGPFeed(f, prefixes)
		if err != nil {
			return err
		}
	case targetIOSXE:
		if f.targetMode != targetModeRender && f.targetMode != targetModeApply {
			return fmt.Errorf("%w: target %q supports %q or %q",
				errUnsupportedTargetMode, targetIOSXE, targetModeRender, targetModeApply)
		}
		candidate = renderIOSXECandidate(f, prefixes)
	default:
		return fmt.Errorf("%w: %q", errUnsupportedTarget, f.target)
	}

	printSample(logger, "target-"+f.target, candidate, f.dryRun)
	logger.Info("target render summary",
		slog.String("target", f.target),
		slog.String("mode", f.targetMode),
		slog.Int("input_count", len(prefixes)),
		slog.String("candidate_hash", hashOf(candidate)))

	if f.dryRun {
		return nil
	}
	if f.targetMode == targetModeApply {
		err = validateIOSXEApplyGuard(f, len(prefixes))
		if err != nil {
			return err
		}

		return applyIOSXEOverSSH(ctx, f, candidate, logger)
	}

	if f.manifestOut != "" {
		return f.writeSigned(candidate)
	}

	return writeTargetOutput(f.targetOutput, candidate)
}

func validateIOSXEApplyGuard(f cliFlags, prefixCount int) error {
	if f.target != targetIOSXE || f.targetMode != targetModeApply {
		return fmt.Errorf("%w: target %q does not support %q", errUnsupportedTargetMode, f.target, f.targetMode)
	}
	if f.iosxeApplyMaxPrefixes > 0 && prefixCount > f.iosxeApplyMaxPrefixes {
		return fmt.Errorf("%w: prefixes=%d max=%d", errApplyPrefixLimit, prefixCount, f.iosxeApplyMaxPrefixes)
	}
	if f.iosxeSSHHost == "" {
		return fmt.Errorf("%w: --iosxe-ssh-host is required", errIOSXEApplyConfig)
	}
	if f.iosxeSSHUser == "" {
		return fmt.Errorf("%w: --iosxe-ssh-user is required", errIOSXEApplyConfig)
	}
	if f.iosxeSSHKeyFile == "" {
		return fmt.Errorf("%w: --iosxe-ssh-key-file is required", errIOSXEApplyConfig)
	}
	if f.iosxeKnownHostsFile == "" {
		return fmt.Errorf("%w: --iosxe-known-hosts-file is required", errIOSXEApplyConfig)
	}
	if f.iosxeSSHPort < 0 || f.iosxeSSHPort > maxTCPPort {
		return fmt.Errorf("%w: invalid --iosxe-ssh-port %d", errIOSXEApplyConfig, f.iosxeSSHPort)
	}

	return nil
}

func writeTargetOutput(path, contents string) error {
	if path == "" || path == targetOutputStdout {
		_, err := fmt.Fprintln(os.Stdout, contents)
		if err != nil {
			return fmt.Errorf("write stdout: %w", err)
		}

		return nil
	}

	err := atomicWrite(path, []byte(contents+"\n"))
	if err != nil {
		return fmt.Errorf("write target output: %w", err)
	}

	return nil
}

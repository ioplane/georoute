package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	errFeedBlock = errors.New("invalid FRR feed block or BGP context")
	frrName      = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
)

func prefixDiff(old, next []netip.Prefix) ([]netip.Prefix, []netip.Prefix) {
	var add, del []netip.Prefix
	// Bit 0 records old membership, bit 1 new membership. Only 01 and 10 change.
	membership := make(map[netip.Prefix]uint8, len(old)+len(next))
	for _, p := range old {
		membership[p.Masked()] |= 1
	}
	for _, p := range next {
		membership[p.Masked()] |= 2
	}
	for p, mask := range membership {
		switch mask {
		case 1:
			del = append(del, p)
		case 2:
			add = append(add, p)
		}
	}
	slices.SortFunc(add, netip.Prefix.Compare)
	slices.SortFunc(del, netip.Prefix.Compare)
	return add, del
}

func feedNetworks(body, rm string, v4 bool) ([]netip.Prefix, error) {
	var old []netip.Prefix
	for line := range strings.SplitSeq(body, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 4 || fields[0] != "network" || fields[2] != "route-map" || fields[3] != rm {
			return nil, errFeedBlock
		}
		p, err := netip.ParsePrefix(fields[1])
		if err != nil || p.Addr().Is4() != v4 {
			return nil, errFeedBlock
		}
		old = append(old, p.Masked())
	}
	return old, nil
}

func bgpContext(before, family string) (string, error) {
	var router, af string
	for raw := range strings.SplitSeq(before, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "router bgp "):
			router, af = line, ""
		case strings.HasPrefix(line, "address-family "):
			af = line
		case line == "exit-address-family":
			af = ""
		case line == "exit" || line == "end" || strings.HasPrefix(line, "router "):
			router, af = "", ""
		}
	}
	asn, err := strconv.ParseUint(strings.TrimPrefix(router, "router bgp "), 10, 32)
	if err != nil || asn == 0 || af != family {
		return "", errFeedBlock
	}
	return router, nil
}

func incrementalBatch(cfg string, f cliFlags, v4, v6 []netip.Prefix) (string, error) {
	if !frrName.MatchString(f.routeMap) || !frrName.MatchString(f.markerPrefix) {
		return "", errFeedBlock
	}
	b4, e4, b6, e6 := f.markers()
	var batch strings.Builder
	for _, block := range []struct {
		begin, end, family string
		next               []netip.Prefix
	}{{b4, e4, "address-family ipv4 unicast", v4}, {b6, e6, "address-family ipv6 unicast", v6}} {
		before, tail, ok := strings.Cut(cfg, block.begin+"\n")
		body, after, found := strings.Cut(tail, block.end)
		if !ok || !found || !strings.HasSuffix(before, "\n") ||
			(body != "" && !strings.HasSuffix(body, "\n")) ||
			(after != "" && !strings.HasPrefix(after, "\n")) ||
			strings.Count(cfg, block.begin) != 1 || strings.Count(cfg, block.end) != 1 {
			return "", errFeedBlock
		}
		router, err := bgpContext(before, block.family)
		if err != nil {
			return "", err
		}
		old, err := feedNetworks(body, f.routeMap, block.begin == b4)
		if err != nil {
			return "", err
		}
		add, del := prefixDiff(old, block.next)
		if f.force && len(add)+len(del) == 0 && len(block.next) > 0 {
			add = append([]netip.Prefix(nil), block.next...)
			slices.SortFunc(add, netip.Prefix.Compare)
		}
		if len(add)+len(del) == 0 {
			continue
		}
		batch.WriteString(router + "\n " + block.family + "\n")
		// Make-before-break: advertise new/covering prefixes before withdrawing old ones.
		for _, p := range add {
			if !p.IsValid() || p.Addr().Is4() != (block.begin == b4) {
				return "", errFeedBlock
			}
			batch.WriteString("  network " + p.String() + " route-map " + f.routeMap + "\n")
		}
		for _, p := range del {
			batch.WriteString("  no network " + p.String() + " route-map " + f.routeMap + "\n")
		}
		batch.WriteString(" exit-address-family\nexit\n")
	}
	return batch.String(), nil
}

func applyIncremental(ctx context.Context, f cliFlags, old []byte, next, batch string) error {
	frrLock, err := acquireLock(filepath.Join(filepath.Dir(f.frrConf), ".georoute-frr.lock"))
	if err != nil {
		return fmt.Errorf("acquire shared frr lock: %w", err)
	}
	defer func() { _ = frrLock.Close() }() // fail-silent-ok: lock release on exit

	if batch == "" {
		return atomicWrite(f.frrConf, []byte(next))
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.frrConf), ".georoute-*")
	if err != nil {
		return fmt.Errorf("create batch: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // fail-silent-ok: private batch cleanup after apply
	_, writeErr := tmp.WriteString(batch)
	err = errors.Join(writeErr, tmp.Close())
	if err != nil {
		return fmt.Errorf("write batch: %w", err)
	}
	err = ctx.Err()
	if err != nil {
		return fmt.Errorf("before incremental update: %w", err)
	}
	err = atomicWrite(f.frrConf, []byte(next))
	if err != nil {
		return err
	}
	runCtx, cancel := context.WithTimeout(ctx, f.frrReloadTimeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, f.vtyshBinary, "-f", tmp.Name()) //nolint:gosec // Operator-selected executable with fixed arguments.
	cmd.Env = []string{envPATH}
	err = cmd.Run()
	if err != nil {
		return errors.Join(fmt.Errorf("vtysh batch failed; check runtime routes: %w", err), atomicWrite(f.frrConf, old))
	}
	return nil
}

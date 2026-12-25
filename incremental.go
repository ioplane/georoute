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
	"time"
)

const (
	oldMemberBit       = uint8(1)
	nextMemberBit      = uint8(2)
	networkFieldsCount = 4
	networkPrefixIdx   = 1
	networkKeywordIdx  = 2
	networkRouteMapIdx = 3
	asnDecimalBase     = 10
	asnBitSize         = 32
	minRouterBGPFields = 3
	vrfRouterBGPFields = 5
	batchTempFileMode  = 0o600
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
		membership[p.Masked()] |= oldMemberBit
	}
	for _, p := range next {
		membership[p.Masked()] |= nextMemberBit
	}
	for p, mask := range membership {
		switch mask {
		case oldMemberBit:
			del = append(del, p)
		case nextMemberBit:
			add = append(add, p)
		default:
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
		if len(fields) != networkFieldsCount ||
			fields[0] != "network" ||
			fields[networkKeywordIdx] != "route-map" ||
			fields[networkRouteMapIdx] != rm {
			return nil, errFeedBlock
		}
		p, err := netip.ParsePrefix(fields[networkPrefixIdx])
		if err != nil || p.Addr().Is4In6() || p.Addr().Is4() != v4 {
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
		case (line == "exit" && af == "") || line == "end" || strings.HasPrefix(line, "router "):
			router, af = "", ""
		}
	}
	if !validRouterBGPHeader(router) || af != family {
		return "", errFeedBlock
	}

	return router, nil
}

func validRouterBGPHeader(router string) bool {
	fields := strings.Fields(router)
	if len(fields) != minRouterBGPFields && len(fields) != vrfRouterBGPFields {
		return false
	}
	if fields[0] != "router" || fields[1] != "bgp" {
		return false
	}
	asn, err := strconv.ParseUint(fields[2], asnDecimalBase, asnBitSize)
	if err != nil || asn == 0 {
		return false
	}
	if len(fields) == vrfRouterBGPFields {
		return fields[3] == "vrf" && frrName.MatchString(fields[4])
	}

	return true
}

type incrementalFamilyBlock struct {
	begin  string
	end    string
	family string
	next   []netip.Prefix
	isV4   bool
}

func incrementalBatch(cfg string, f cliFlags, v4, v6 []netip.Prefix) (string, error) {
	if !frrName.MatchString(f.routeMap) || !frrName.MatchString(f.markerPrefix) {
		return "", errFeedBlock
	}
	b4, e4, b6, e6 := f.markers()
	blocks := []incrementalFamilyBlock{
		{begin: b4, end: e4, family: "address-family ipv4 unicast", next: v4, isV4: true},
		{begin: b6, end: e6, family: "address-family ipv6 unicast", next: v6, isV4: false},
	}
	var batch strings.Builder
	for _, block := range blocks {
		err := appendFamilyIncrementalBatch(&batch, cfg, f, block)
		if err != nil {
			return "", err
		}
	}

	return batch.String(), nil
}

func appendFamilyIncrementalBatch(
	batch *strings.Builder,
	cfg string,
	f cliFlags,
	block incrementalFamilyBlock,
) error {
	before, body, err := cutStrictMarkerBlock(cfg, block.begin, block.end)
	if err != nil {
		return err
	}
	router, err := bgpContext(before, block.family)
	if err != nil {
		return err
	}
	old, err := feedNetworks(body, f.routeMap, block.isV4)
	if err != nil {
		return err
	}
	add, del := prefixDiff(old, block.next)
	if f.force && len(add)+len(del) == 0 && len(block.next) > 0 {
		add = append([]netip.Prefix(nil), block.next...)
		slices.SortFunc(add, netip.Prefix.Compare)
	}
	if len(add)+len(del) == 0 {
		return nil
	}
	batch.WriteString(router + "\n " + block.family + "\n")
	// Make-before-break: advertise new/covering prefixes before withdrawing old ones.
	for _, p := range add {
		if !p.IsValid() || p.Addr().Is4In6() || p.Addr().Is4() != block.isV4 {
			return errFeedBlock
		}
		batch.WriteString("  network " + p.String() + " route-map " + f.routeMap + "\n")
	}
	for _, p := range del {
		batch.WriteString("  no network " + p.String() + " route-map " + f.routeMap + "\n")
	}
	batch.WriteString(" exit-address-family\nexit\n")

	return nil
}

func cutStrictMarkerBlock(cfg, begin, end string) (string, string, error) {
	before, tail, ok := strings.Cut(cfg, begin+"\n")
	body, after, found := strings.Cut(tail, end)
	if !ok || !found || !strings.HasSuffix(before, "\n") {
		return "", "", errFeedBlock
	}
	if (body != "" && !strings.HasSuffix(body, "\n")) || (after != "" && !strings.HasPrefix(after, "\n")) {
		return "", "", errFeedBlock
	}
	if strings.Count(cfg, begin) != 1 || strings.Count(cfg, end) != 1 {
		return "", "", errFeedBlock
	}

	return before, body, nil
}

func reverseIncrementalBatch(batch string) string {
	var rev strings.Builder
	for line := range strings.SplitSeq(batch, "\n") {
		switch {
		case strings.HasPrefix(line, "  no network "):
			rev.WriteString("  network " + strings.TrimPrefix(line, "  no network ") + "\n")
		case strings.HasPrefix(line, "  network "):
			rev.WriteString("  no network " + strings.TrimPrefix(line, "  network ") + "\n")
		case line != "":
			rev.WriteString(line + "\n")
		}
	}

	return rev.String()
}

func applyIncremental(ctx context.Context, f cliFlags, old []byte, next, batch string) error {
	lockPath := filepath.Join(filepath.Dir(f.frrConf), sharedFRRLockName)
	frrLock, err := acquireLockWait(ctx, lockPath)
	if err != nil {
		return fmt.Errorf("acquire shared frr lock: %w", err)
	}
	defer closeBestEffort(frrLock)

	return applyIncrementalLocked(ctx, f, old, next, batch)
}

func applyIncrementalLocked(ctx context.Context, f cliFlags, old []byte, next, batch string) error {
	if batch == "" {
		return atomicWrite(f.frrConf, []byte(next))
	}
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("before incremental update: %w", err)
	}

	timeout := f.frrReloadTimeout
	if timeout <= 0 {
		timeout = defaultFrrReloadTimeout
	}
	vtysh := f.vtyshBinary
	if vtysh == "" {
		vtysh = defaultVtyshBinary
	}

	// Detach live vtysh + config commit from parent cancellation so SIGTERM
	// never leaves FRR's running RIB and on-disk frr.conf diverged.
	commitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()

	err = runVtyshBatch(commitCtx, filepath.Dir(f.frrConf), vtysh, batch)
	if err != nil {
		// Best-effort compensating rollback for any prefix statements applied
		// before vtysh exited non-zero, and ensure on-disk config matches old.
		revertErr := runVtyshBatch(commitCtx, filepath.Dir(f.frrConf), vtysh, reverseIncrementalBatch(batch))
		restoreErr := atomicWrite(f.frrConf, old)

		return errors.Join(fmt.Errorf("vtysh batch failed; runtime rollback attempted: %w", err), revertErr, restoreErr)
	}

	writeErr := atomicWrite(f.frrConf, []byte(next))
	if writeErr != nil {
		revertErr := runVtyshBatch(commitCtx, filepath.Dir(f.frrConf), vtysh, reverseIncrementalBatch(batch))

		return errors.Join(fmt.Errorf("write frr.conf after vtysh: %w", writeErr), revertErr)
	}

	return nil
}

func runVtyshBatch(ctx context.Context, dir, vtyshBinary, batch string) error {
	tmp, err := os.CreateTemp(dir, ".georoute-*")
	if err != nil {
		return fmt.Errorf("create batch: %w", err)
	}
	tmpName := tmp.Name()
	defer removeBestEffort(tmpName)

	chmodErr := tmp.Chmod(batchTempFileMode)
	_, writeErr := tmp.WriteString(batch)
	err = errors.Join(chmodErr, writeErr, tmp.Close())
	if err != nil {
		return fmt.Errorf("write batch: %w", err)
	}

	cmd := exec.CommandContext(ctx, vtyshBinary, "-f", tmpName)
	cmd.Env = []string{envPATH}
	runErr := cmd.Run()
	if runErr != nil {
		return fmt.Errorf("vtysh -f: %w", runErr)
	}

	return nil
}

const (
	sharedFRRLockName = ".georoute-frr.lock"
	lockPollInterval  = 50 * time.Millisecond
)

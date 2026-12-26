package frr

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/fsio"
)

const (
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

// ErrFeedBlock reports a malformed FRR marker block, foreign statement, or invalid BGP context.
var ErrFeedBlock = errors.New("invalid FRR feed block or BGP context")

type incrementalFamilyBlock struct {
	begin  string
	end    string
	family string
	next   []netip.Prefix
	isV4   bool
}

// FeedNetworks parses and validates existing `network <cidr> route-map <rm>` lines inside body.
func FeedNetworks(body, rm string, v4 bool) ([]netip.Prefix, error) {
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
			return nil, ErrFeedBlock
		}
		p, err := netip.ParsePrefix(fields[networkPrefixIdx])
		if err != nil || p.Addr().Is4In6() || p.Addr().Is4() != v4 {
			return nil, ErrFeedBlock
		}
		old = append(old, p.Masked())
	}

	return old, nil
}

// BGPContext verifies that before ends inside a valid `router bgp <asn> [vrf <name>]`
// and matching `address-family` stanza.
func BGPContext(before, family string) (string, error) {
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
		return "", ErrFeedBlock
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

// IncrementalBatch builds a make-before-break `vtysh -f` command batch transforming
// the marker blocks in cfgText into v4 and v6.
func IncrementalBatch(cfgText string, cfg Config, v4, v6 []netip.Prefix) (string, error) {
	if !frrName.MatchString(cfg.RouteMap) || !frrName.MatchString(cfg.MarkerPrefix) {
		return "", ErrFeedBlock
	}
	b4, e4, b6, e6 := Markers(cfg.MarkerPrefix)
	blocks := []incrementalFamilyBlock{
		{begin: b4, end: e4, family: "address-family ipv4 unicast", next: v4, isV4: true},
		{begin: b6, end: e6, family: "address-family ipv6 unicast", next: v6, isV4: false},
	}
	var batch strings.Builder
	for _, block := range blocks {
		if err := appendFamilyIncrementalBatch(&batch, cfgText, cfg, block); err != nil {
			return "", err
		}
	}

	return batch.String(), nil
}

func appendFamilyIncrementalBatch(
	batch *strings.Builder,
	cfgText string,
	cfg Config,
	block incrementalFamilyBlock,
) error {
	before, body, err := CutStrictMarkerBlock(cfgText, block.begin, block.end)
	if err != nil {
		return err
	}
	router, err := BGPContext(before, block.family)
	if err != nil {
		return err
	}
	old, err := FeedNetworks(body, cfg.RouteMap, block.isV4)
	if err != nil {
		return err
	}
	add, del := cover.PrefixDiff(old, block.next)
	if cfg.Force && len(add)+len(del) == 0 && len(block.next) > 0 {
		add = append([]netip.Prefix(nil), block.next...)
		slices.SortFunc(add, netip.Prefix.Compare)
	}
	if len(add)+len(del) == 0 {
		return nil
	}
	batch.WriteString(router + "\n " + block.family + "\n")
	for _, p := range add {
		if !p.IsValid() || p.Addr().Is4In6() || p.Addr().Is4() != block.isV4 {
			return ErrFeedBlock
		}
		batch.WriteString("  network " + p.String() + " route-map " + cfg.RouteMap + "\n")
	}
	for _, p := range del {
		batch.WriteString("  no network " + p.String() + " route-map " + cfg.RouteMap + "\n")
	}
	batch.WriteString(" exit-address-family\nexit\n")

	return nil
}

// CutStrictMarkerBlock extracts the prefix before begin and the body between
// unique line-aligned begin and end markers.
func CutStrictMarkerBlock(cfg, begin, end string) (string, string, error) {
	before, tail, ok := strings.Cut(cfg, begin+"\n")
	body, after, found := strings.Cut(tail, end)
	if !ok || !found || !strings.HasSuffix(before, "\n") {
		return "", "", ErrFeedBlock
	}
	if (body != "" && !strings.HasSuffix(body, "\n")) || (after != "" && !strings.HasPrefix(after, "\n")) {
		return "", "", ErrFeedBlock
	}
	if strings.Count(cfg, begin) != 1 || strings.Count(cfg, end) != 1 {
		return "", "", ErrFeedBlock
	}

	return before, body, nil
}

// ReverseIncrementalBatch inverts `network` and `no network` statements for compensating rollback.
func ReverseIncrementalBatch(batch string) string {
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

// ApplyIncremental acquires the shared frr.conf flock and runs ApplyIncrementalLocked.
func ApplyIncremental(ctx context.Context, cfg Config, old []byte, next, batch string) error {
	lockPath := filepath.Join(filepath.Dir(cfg.ConfPath), SharedLockName)
	frrLock, err := fsio.AcquireLockWait(ctx, lockPath)
	if err != nil {
		return fmt.Errorf("acquire shared frr lock: %w", err)
	}
	defer fsio.CloseQuietly(frrLock)

	return ApplyIncrementalLocked(ctx, cfg, old, next, batch)
}

// ApplyIncrementalLocked executes a vtysh incremental batch and commits next to
// cfg.ConfPath, attempting compensating runtime and on-disk rollback on error.
func ApplyIncrementalLocked(ctx context.Context, cfg Config, old []byte, next, batch string) error {
	if batch == "" {
		if err := fsio.AtomicWrite(cfg.ConfPath, []byte(next)); err != nil {
			return fmt.Errorf("write unchanged frr.conf: %w", err)
		}

		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("before incremental update: %w", err)
	}

	timeout := cfg.ReloadTimeout
	if timeout <= 0 {
		timeout = DefaultReloadTimeout
	}
	vtysh := cfg.VtyshBinary
	if vtysh == "" {
		vtysh = DefaultVtyshBinary
	}

	commitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()

	dir := filepath.Dir(cfg.ConfPath)
	if err := runVtyshBatch(commitCtx, dir, vtysh, batch); err != nil {
		revertErr := runVtyshBatch(commitCtx, dir, vtysh, ReverseIncrementalBatch(batch))
		restoreErr := fsio.AtomicWrite(cfg.ConfPath, old)

		return errors.Join(fmt.Errorf("vtysh batch failed; runtime rollback attempted: %w", err), revertErr, restoreErr)
	}

	if writeErr := fsio.AtomicWrite(cfg.ConfPath, []byte(next)); writeErr != nil {
		revertErr := runVtyshBatch(commitCtx, dir, vtysh, ReverseIncrementalBatch(batch))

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
	defer fsio.RemoveQuietly(tmpName)

	chmodErr := tmp.Chmod(batchTempFileMode)
	_, writeErr := tmp.WriteString(batch)
	if err := errors.Join(chmodErr, writeErr, tmp.Close()); err != nil {
		return fmt.Errorf("write batch: %w", err)
	}

	cmd := exec.CommandContext(ctx, vtyshBinary, "-f", tmpName)
	cmd.Env = []string{envPATH}
	if runErr := cmd.Run(); runErr != nil {
		return fmt.Errorf("vtysh -f: %w", runErr)
	}

	return nil
}

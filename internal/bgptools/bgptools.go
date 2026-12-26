// Package bgptools implements bounded streaming validation, disk caching,
// candidate diffing, and multi-source DFZ ingestion for bgp.tools asns.csv
// and table.jsonl feeds.
package bgptools

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/provenance"
	"github.com/ioplane/georoute/internal/providers"
)

const (
	maxTable         = 256 << 20
	maxASNs          = 32 << 20
	maxLine          = 8192
	scannerSlack     = 2
	asnCSVColumns    = 3
	asnPrefixLen     = 2
	maxBGPPrefixes   = 250000
	asnCacheTTL      = 24 * time.Hour
	tableCacheTTL    = 2 * time.Hour
	maxAgentLen      = 256
	maxASNListStrLen = 4096
	asnDecimalBase   = 10
	asnBitSize       = 32
)

var (
	// ErrData reports malformed, truncated, or oversized bgp.tools CSV/JSONL payloads.
	ErrData = errors.New("invalid or oversized bgp.tools data")
	// ErrOptions reports missing or unsafe --bgptools-* CLI parameters.
	ErrOptions = errors.New("require numeric ASNs, contact User-Agent, dedicated cache and output or merge")
)

// Config holds --bgptools-* runtime parameters and collision-checked paths.
type Config struct {
	ASNs          string
	UserAgent     string
	CacheDir      string
	OutputPath    string
	ReservedPaths []string
	HTTPTimeout   time.Duration
	Merge         bool
	DryRun        bool
	AutoASNs      bool
}

// ParseASN parses a positive 32-bit decimal ASN string (with optional "AS" prefix).
func ParseASN(value string) (uint32, error) {
	trimmed := strings.TrimSpace(value)
	trimmed = strings.TrimPrefix(trimmed, "AS")
	trimmed = strings.TrimPrefix(trimmed, "as")
	n, err := strconv.ParseUint(trimmed, asnDecimalBase, asnBitSize)
	if err != nil || n == 0 {
		return 0, ErrData
	}

	return uint32(n), nil
}

// Extras cross-checks ASNs against bgp.tools, optionally writes missing
// candidate prefixes to cfg.OutputPath, and returns them when cfg.Merge is set.
func Extras(ctx context.Context, cfg Config, v4, v6 []netip.Prefix) ([]netip.Prefix, error) {
	if cfg.ASNs == "" && !cfg.Merge && cfg.OutputPath == "" && cfg.UserAgent == "" && cfg.CacheDir == "" {
		return nil, nil
	}
	want, err := selectedASNs(cfg)
	if err != nil {
		return nil, err
	}
	err = cachedFetch(ctx, cfg, "asns.csv", asnCacheTTL, func(r io.Reader) error {
		return CheckASNs(r, want)
	})
	if err != nil {
		return nil, err
	}
	var table []netip.Prefix
	err = cachedFetch(ctx, cfg, "table.jsonl", tableCacheTTL, func(r io.Reader) error {
		var parseErr error
		table, parseErr = ParseTable(r, want)

		return parseErr
	})
	if err != nil {
		return nil, err
	}
	add, _ := cover.PrefixDiff(slices.Concat(v4, v6), table)
	if cfg.OutputPath != "" && !cfg.DryRun {
		if err := fsio.AtomicWrite(cfg.OutputPath, []byte(cover.RenderLines(add))); err != nil {
			return nil, fmt.Errorf("write bgptools output: %w", err)
		}
	}
	if !cfg.Merge {
		return nil, nil
	}

	return add, nil
}

// CollectMultiSource ingests bgp.tools routes into a multi-source providers.Snapshot
// using either explicit cfg.ASNs or national ASNs already discovered in accumulated.
func CollectMultiSource(
	ctx context.Context,
	cfg Config,
	country string,
	accumulated *providers.Snapshot,
) (*providers.Snapshot, error) {
	wantASNs, err := resolveMultiSourceASNs(cfg, country, accumulated)
	if err != nil {
		return nil, err
	}
	err = cachedFetch(ctx, cfg, "asns.csv", asnCacheTTL, func(r io.Reader) error {
		return CheckASNsSubset(r, wantASNs, cfg.ASNs != "")
	})
	if err != nil {
		return nil, err
	}
	snap := providers.NewSnapshot()
	err = cachedFetch(ctx, cfg, "table.jsonl", tableCacheTTL, func(r io.Reader) error {
		return collectTableObservations(r, country, wantASNs, accumulated.ASNs, snap)
	})
	if err != nil {
		return nil, err
	}

	return snap, nil
}

func resolveMultiSourceASNs(
	cfg Config,
	cc string,
	accumulated *providers.Snapshot,
) (map[uint32]bool, error) {
	contact := strings.Contains(cfg.UserAgent, "@") || strings.Contains(cfg.UserAgent, "https://")
	if cfg.CacheDir == "" || len(cfg.UserAgent) > maxAgentLen || !contact ||
		strings.ContainsAny(cfg.UserAgent, "\r\n") {
		return nil, ErrOptions
	}
	if cfg.ASNs != "" {
		want := make(map[uint32]bool)
		for value := range strings.SplitSeq(cfg.ASNs, ",") {
			n, err := ParseASN(value)
			if err != nil {
				return nil, ErrOptions
			}
			want[n] = true
		}

		return want, nil
	}
	if !cfg.AutoASNs {
		return nil, ErrOptions
	}
	discovered := accumulated.CountryASNs(cc)
	if len(discovered) == 0 {
		return nil, fmt.Errorf("%w: bgptools auto-ASN requires rir, ipinfo, iplocate, or --asn-catalog", ErrOptions)
	}
	want := make(map[uint32]bool, len(discovered))
	for asn := range discovered {
		want[asn] = true
	}

	return want, nil
}

// CheckASNs verifies that every ASN in want appears in bgp.tools asns.csv.
func CheckASNs(r io.Reader, want map[uint32]bool) error {
	return CheckASNsSubset(r, want, true)
}

// CheckASNsSubset verifies that all (when requireAll) or at least one ASN in
// want appears in bgp.tools asns.csv.
func CheckASNsSubset(r io.Reader, want map[uint32]bool, requireAll bool) error {
	header := true
	seen := make(map[uint32]bool)
	err := scanBGP(r, maxASNs, func(line []byte) error {
		if header {
			header = false
			if string(line) != "asn,name,class" {
				return ErrData
			}

			return nil
		}
		row, csvErr := csv.NewReader(bytes.NewReader(line)).Read()
		if csvErr != nil || len(row) != asnCSVColumns || !strings.HasPrefix(row[0], "AS") ||
			row[1] == "" || row[2] == "" {
			return ErrData
		}
		n, asnErr := ParseASN(row[0][asnPrefixLen:])
		if asnErr != nil {
			return asnErr
		}
		if want[n] {
			seen[n] = true
		}

		return nil
	})
	if err != nil {
		return err
	}
	if requireAll && len(seen) != len(want) {
		return ErrData
	}
	if !requireAll && len(seen) == 0 {
		return ErrData
	}

	return nil
}

// ParseTable extracts canonical non-default prefixes announced by want ASNs from table.jsonl.
func ParseTable(r io.Reader, want map[uint32]bool) ([]netip.Prefix, error) {
	//nolint:tagliatelle // External bgp.tools JSONL schema uses PascalCase keys.
	type bgpTableRow struct {
		CIDR string `json:"CIDR"`
		ASN  uint32 `json:"ASN"`
		Hits uint32 `json:"Hits"`
	}
	var prefixes []netip.Prefix
	err := scanBGP(r, maxTable, func(line []byte) error {
		var row bgpTableRow
		if json.Unmarshal(line, &row, json.RejectUnknownMembers(true)) != nil || row.ASN == 0 {
			return ErrData
		}
		p, parseErr := netip.ParsePrefix(row.CIDR)
		if parseErr != nil || p != p.Masked() || p.Addr().Is4In6() {
			return ErrData
		}
		if want[row.ASN] {
			if len(prefixes) >= maxBGPPrefixes || p.Bits() == 0 {
				return ErrData
			}
			prefixes = append(prefixes, p)
		}

		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(prefixes) == 0 {
		return nil, ErrData
	}

	return prefixes, nil
}

func collectTableObservations(
	r io.Reader,
	cc string,
	want map[uint32]bool,
	catalog map[uint32]providers.ASNMeta,
	snap *providers.Snapshot,
) error {
	//nolint:tagliatelle // External bgp.tools JSONL schema uses PascalCase keys.
	type bgpTableRow struct {
		CIDR string `json:"CIDR"`
		ASN  uint32 `json:"ASN"`
		Hits uint32 `json:"Hits"`
	}
	matched := 0
	err := scanBGP(r, maxTable, func(line []byte) error {
		var row bgpTableRow
		if json.Unmarshal(line, &row, json.RejectUnknownMembers(true)) != nil || row.ASN == 0 {
			return ErrData
		}
		p, parseErr := netip.ParsePrefix(row.CIDR)
		if parseErr != nil || p != p.Masked() || p.Addr().Is4In6() {
			return ErrData
		}
		if p.Bits() == 0 {
			return nil
		}
		snap.DFZPrefixes = append(snap.DFZPrefixes, p)
		if want[row.ASN] {
			if matched >= maxBGPPrefixes {
				return ErrData
			}
			matched++
			snap.Observations = append(snap.Observations, provenance.Observation{
				Prefix:    p,
				Source:    provenance.SourceBGPRPKI,
				Country:   cc,
				Policy:    provenance.Policy201,
				Provider:  catalog[row.ASN].Provider,
				OriginASN: row.ASN,
			})
		}

		return nil
	})
	if err != nil {
		return err
	}
	if matched == 0 {
		return ErrData
	}

	return nil
}

func scanBGP(r io.Reader, limit int64, visit func([]byte) error) error {
	input := &io.LimitedReader{R: r, N: limit + 1}
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, maxLine+scannerSlack), maxLine+scannerSlack)
	rows := 0
	for scanner.Scan() {
		rows++
		line := scanner.Bytes()
		if len(line) == 0 || len(line) > maxLine || !utf8.Valid(line) || input.N == 0 {
			return ErrData
		}
		if err := visit(line); err != nil {
			return err
		}
	}
	if scanner.Err() != nil || input.N == 0 || rows == 0 {
		return ErrData
	}

	return nil
}

func cachedFetch(ctx context.Context, cfg Config, name string, ttl time.Duration, parse func(io.Reader) error) error {
	path := filepath.Join(cfg.CacheDir, name)
	fresh, err := tryReadFreshCache(path, ttl, parse)
	if err != nil || fresh {
		return err
	}
	if cfg.DryRun {
		return downloadAndParse(ctx, cfg, name, parse, "")
	}

	return downloadAndParse(ctx, cfg, name, parse, path)
}

func tryReadFreshCache(path string, ttl time.Duration, parse func(io.Reader) error) (bool, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}

		return false, fmt.Errorf("open cache: %w", err)
	}
	info, statErr := file.Stat()
	if statErr != nil {
		fsio.CloseQuietly(file)

		return false, fmt.Errorf("stat cache: %w", statErr)
	}
	age := time.Since(info.ModTime())
	if age < 0 || !info.Mode().IsRegular() {
		fsio.CloseQuietly(file)

		return false, ErrData
	}
	if age >= ttl {
		fsio.CloseQuietly(file)

		return false, nil
	}

	return true, errors.Join(parse(file), file.Close())
}

func downloadAndParse(
	ctx context.Context,
	cfg Config,
	name string,
	parse func(io.Reader) error,
	publishPath string,
) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://bgp.tools/"+name, nil)
	if err != nil {
		return ErrOptions
	}
	req.Header.Set("User-Agent", cfg.UserAgent)
	client := http.Client{
		Timeout: cfg.HTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req) //nolint:bodyclose // fsio.CloseQuietly closes resp.Body.
	if err != nil {
		return fmt.Errorf("%w: download failed", ErrData)
	}
	defer fsio.CloseQuietly(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: HTTP %d", ErrData, resp.StatusCode)
	}
	if publishPath == "" {
		return parse(resp.Body)
	}
	tmp, err := os.CreateTemp(cfg.CacheDir, ".download-*")
	if err != nil {
		return fmt.Errorf("stage cache: %w", err)
	}
	tmpName := tmp.Name()
	defer fsio.RemoveQuietly(tmpName)

	if err := errors.Join(parse(io.TeeReader(resp.Body, tmp)), tmp.Sync(), tmp.Close()); err != nil {
		return fmt.Errorf("validate download: %w", err)
	}
	if err := os.Rename(tmpName, publishPath); err != nil {
		return fmt.Errorf("publish cache: %w", err)
	}

	return nil
}

func selectedASNs(cfg Config) (map[uint32]bool, error) {
	contact := strings.Contains(cfg.UserAgent, "@") || strings.Contains(cfg.UserAgent, "https://")
	if cfg.CacheDir == "" || (cfg.OutputPath == "" && !cfg.Merge) ||
		len(cfg.UserAgent) > maxAgentLen || !contact || strings.ContainsAny(cfg.UserAgent, "\r\n") ||
		cfg.ASNs == "" || len(cfg.ASNs) > maxASNListStrLen || cfg.HTTPTimeout < 0 {
		return nil, ErrOptions
	}
	if err := checkOutputPathCollisions(cfg); err != nil {
		return nil, err
	}
	want := make(map[uint32]bool)
	for value := range strings.SplitSeq(cfg.ASNs, ",") {
		n, parseErr := ParseASN(value)
		if parseErr != nil {
			return nil, ErrOptions
		}
		want[n] = true
	}

	return want, nil
}

func checkOutputPathCollisions(cfg Config) error {
	if cfg.OutputPath == "" {
		return nil
	}
	reserved := append([]string{
		filepath.Join(cfg.CacheDir, "asns.csv"),
		filepath.Join(cfg.CacheDir, "table.jsonl"),
	}, cfg.ReservedPaths...)
	cleanOut := filepath.Clean(cfg.OutputPath)
	for _, path := range reserved {
		if path != "" && filepath.Clean(path) == cleanOut {
			return ErrOptions
		}
	}

	return nil
}

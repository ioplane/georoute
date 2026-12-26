package main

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

	"github.com/ioplane/georoute/internal/provenance"
	"github.com/ioplane/georoute/internal/providers"
)

var (
	errBGPData    = errors.New("invalid or oversized bgp.tools data")
	errBGPOptions = errors.New("require numeric ASNs, contact User-Agent, dedicated cache and output or merge")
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
)

func scanBGP(r io.Reader, limit int64, visit func([]byte) error) error {
	input := &io.LimitedReader{R: r, N: limit + 1}
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, maxLine+scannerSlack), maxLine+scannerSlack)
	rows := 0
	for scanner.Scan() {
		rows++
		line := scanner.Bytes()
		if len(line) == 0 || len(line) > maxLine || !utf8.Valid(line) || input.N == 0 {
			return errBGPData
		}
		err := visit(line)
		if err != nil {
			return err
		}
	}
	if scanner.Err() != nil || input.N == 0 || rows == 0 {
		return errBGPData
	}

	return nil
}

func parseASN(value string) (uint32, error) {
	n, err := strconv.ParseUint(value, asnDecimalBase, asnBitSize)
	if err != nil || n == 0 {
		return 0, errBGPData
	}

	return uint32(n), nil
}

func checkASNs(r io.Reader, want map[uint32]bool) error {
	return checkASNsSubset(r, want, true)
}

func checkASNsSubset(r io.Reader, want map[uint32]bool, requireAll bool) error {
	header := true
	seen := make(map[uint32]bool)
	err := scanBGP(r, maxASNs, func(line []byte) error {
		if header {
			header = false
			if string(line) != "asn,name,class" {
				return errBGPData
			}

			return nil
		}
		row, csvErr := csv.NewReader(bytes.NewReader(line)).Read()
		if csvErr != nil || len(row) != asnCSVColumns || !strings.HasPrefix(row[0], "AS") ||
			row[1] == "" || row[2] == "" {
			return errBGPData
		}
		n, asnErr := parseASN(row[0][asnPrefixLen:])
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
		return errBGPData
	}
	if !requireAll && len(seen) == 0 {
		return errBGPData
	}

	return nil
}

func collectBGPTableObservations(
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
			return errBGPData
		}
		p, parseErr := netip.ParsePrefix(row.CIDR)
		if parseErr != nil || p != p.Masked() || p.Addr().Is4In6() {
			return errBGPData
		}
		if p.Bits() == 0 {
			return nil
		}
		snap.DFZPrefixes = append(snap.DFZPrefixes, p)
		if want[row.ASN] {
			if matched >= maxBGPPrefixes {
				return errBGPData
			}
			matched++
			pt := catalog[row.ASN].Provider
			snap.Observations = append(snap.Observations, provenance.Observation{
				Prefix:    p,
				Source:    provenance.SourceBGPRPKI,
				Country:   cc,
				Policy:    provenance.Policy201,
				Provider:  pt,
				OriginASN: row.ASN,
			})
		}

		return nil
	})
	if err != nil {
		return err
	}
	if matched == 0 {
		return errBGPData
	}

	return nil
}

func parseTable(r io.Reader, want map[uint32]bool) ([]netip.Prefix, error) {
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
			return errBGPData
		}
		p, parseErr := netip.ParsePrefix(row.CIDR)
		if parseErr != nil || p != p.Masked() || p.Addr().Is4In6() {
			return errBGPData
		}
		if want[row.ASN] {
			if len(prefixes) >= maxBGPPrefixes || p.Bits() == 0 {
				return errBGPData
			}
			prefixes = append(prefixes, p)
		}

		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(prefixes) == 0 {
		return nil, errBGPData
	}

	return prefixes, nil
}

func cachedBGP(ctx context.Context, f cliFlags, name string, ttl time.Duration, parse func(io.Reader) error) error {
	path := filepath.Join(f.bgpToolsCache, name)
	fresh, err := tryReadFreshBGPCache(path, ttl, parse)
	if err != nil || fresh {
		return err
	}
	if f.dryRun {
		return downloadAndParseBGP(ctx, f, name, parse, "")
	}

	return downloadAndParseBGP(ctx, f, name, parse, path)
}

func tryReadFreshBGPCache(path string, ttl time.Duration, parse func(io.Reader) error) (bool, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}

		return false, fmt.Errorf("open cache: %w", err)
	}
	info, statErr := file.Stat()
	if statErr != nil {
		closeBestEffort(file)

		return false, fmt.Errorf("stat cache: %w", statErr)
	}
	age := time.Since(info.ModTime())
	if age < 0 || !info.Mode().IsRegular() {
		closeBestEffort(file)

		return false, errBGPData
	}
	if age >= ttl {
		closeBestEffort(file)

		return false, nil
	}

	return true, errors.Join(parse(file), file.Close())
}

func downloadAndParseBGP(
	ctx context.Context,
	f cliFlags,
	name string,
	parse func(io.Reader) error,
	publishPath string,
) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://bgp.tools/"+name, nil)
	if err != nil {
		return errBGPOptions
	}
	req.Header.Set("User-Agent", f.bgpToolsAgent)
	client := http.Client{
		Timeout: f.httpTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: download failed", errBGPData)
	}
	defer closeBestEffort(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: HTTP %d", errBGPData, resp.StatusCode)
	}
	if publishPath == "" {
		return parse(resp.Body)
	}
	tmp, err := os.CreateTemp(f.bgpToolsCache, ".download-*")
	if err != nil {
		return fmt.Errorf("stage cache: %w", err)
	}
	tmpName := tmp.Name()
	defer removeBestEffort(tmpName)

	err = errors.Join(parse(io.TeeReader(resp.Body, tmp)), tmp.Sync(), tmp.Close())
	if err != nil {
		return fmt.Errorf("validate download: %w", err)
	}
	err = os.Rename(tmpName, publishPath)
	if err != nil {
		return fmt.Errorf("publish cache: %w", err)
	}

	return nil
}

func bgpToolsExtras(ctx context.Context, f cliFlags, v4, v6 []netip.Prefix) ([]netip.Prefix, error) {
	if f.bgpToolsASNs == "" && !f.bgpToolsMerge && f.bgpToolsOutput == "" &&
		f.bgpToolsAgent == "" && f.bgpToolsCache == "" {
		return nil, nil
	}
	want, err := selectedASNs(f)
	if err != nil {
		return nil, err
	}
	err = cachedBGP(ctx, f, "asns.csv", asnCacheTTL, func(r io.Reader) error {
		return checkASNs(r, want)
	})
	if err != nil {
		return nil, err
	}
	var table []netip.Prefix
	err = cachedBGP(ctx, f, "table.jsonl", tableCacheTTL, func(r io.Reader) error {
		var parseErr error
		table, parseErr = parseTable(r, want)

		return parseErr
	})
	if err != nil {
		return nil, err
	}
	add, _ := prefixDiff(slices.Concat(v4, v6), table)
	if f.bgpToolsOutput != "" && !f.dryRun {
		err = atomicWrite(f.bgpToolsOutput, []byte(renderPrefixLines(add)))
		if err != nil {
			return nil, err
		}
	}
	if !f.bgpToolsMerge {
		return nil, nil
	}

	return add, nil
}

func appendCandidates(v4, v6, candidates []netip.Prefix) ([]netip.Prefix, []netip.Prefix) {
	for _, p := range candidates {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}

	return v4, v6
}

func selectedASNs(f cliFlags) (map[uint32]bool, error) {
	contact := strings.Contains(f.bgpToolsAgent, "@") || strings.Contains(f.bgpToolsAgent, "https://")
	if f.bgpToolsCache == "" || (f.bgpToolsOutput == "" && !f.bgpToolsMerge) ||
		len(f.bgpToolsAgent) > maxAgentLen || !contact || strings.ContainsAny(f.bgpToolsAgent, "\r\n") ||
		f.bgpToolsASNs == "" || len(f.bgpToolsASNs) > maxASNListStrLen || f.httpTimeout < 0 {
		return nil, errBGPOptions
	}
	err := checkBGPOutputPathCollisions(f)
	if err != nil {
		return nil, err
	}
	want := make(map[uint32]bool)
	for value := range strings.SplitSeq(f.bgpToolsASNs, ",") {
		n, parseErr := parseASN(value)
		if parseErr != nil {
			return nil, errBGPOptions
		}
		want[n] = true
	}

	return want, nil
}

func checkBGPOutputPathCollisions(f cliFlags) error {
	if f.bgpToolsOutput == "" {
		return nil
	}
	reserved := []string{
		f.frrConf,
		f.cacheFile,
		f.extrasV4File,
		f.extrasV6File,
		filepath.Join(f.bgpToolsCache, "asns.csv"),
		filepath.Join(f.bgpToolsCache, "table.jsonl"),
	}
	cleanOut := filepath.Clean(f.bgpToolsOutput)
	for _, path := range reserved {
		if path != "" && filepath.Clean(path) == cleanOut {
			return errBGPOptions
		}
	}

	return nil
}

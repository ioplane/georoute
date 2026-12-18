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
)

var (
	errBGPData    = errors.New("invalid or oversized bgp.tools data")
	errBGPOptions = errors.New("require numeric ASNs, contact User-Agent, dedicated cache and output or merge")
)

const (
	maxTable = 256 << 20
	maxASNs  = 32 << 20
	maxLine  = 8192
)

func scanBGP(r io.Reader, limit int64, visit func([]byte) error) error {
	input := &io.LimitedReader{R: r, N: limit + 1}
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, maxLine+2), maxLine+2)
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
	n, err := strconv.ParseUint(value, 10, 32)
	if err != nil || n == 0 {
		return 0, errBGPData
	}
	return uint32(n), nil
}

func checkASNs(r io.Reader, want map[uint32]bool) error {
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
		row, err := csv.NewReader(bytes.NewReader(line)).Read()
		if err != nil || len(row) != 3 || !strings.HasPrefix(row[0], "AS") || row[1] == "" || row[2] == "" {
			return errBGPData
		}
		n, err := parseASN(row[0][2:])
		if err != nil {
			return err
		}
		if want[n] {
			seen[n] = true
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(seen) != len(want) {
		return errBGPData
	}
	return nil
}

func parseTable(r io.Reader, want map[uint32]bool) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	err := scanBGP(r, maxTable, func(line []byte) error {
		var row struct {
			CIDR string
			ASN  uint32
			Hits uint32
		}
		if json.Unmarshal(line, &row, json.RejectUnknownMembers(true)) != nil || row.ASN == 0 {
			return errBGPData
		}
		p, err := netip.ParsePrefix(row.CIDR)
		if err != nil || p != p.Masked() || p.Addr().Is4In6() {
			return errBGPData
		}
		if want[row.ASN] {
			if len(prefixes) >= 250000 || p.Bits() == 0 {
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
	info, err := os.Stat(path)
	if err == nil {
		age := time.Since(info.ModTime())
		if age < 0 || !info.Mode().IsRegular() {
			return errBGPData
		}
		if age < ttl {
			file, openErr := os.Open(path)
			if openErr != nil {
				return fmt.Errorf("open cache: %w", openErr)
			}
			return errors.Join(parse(file), file.Close())
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat cache: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://bgp.tools/"+name, nil)
	if err != nil {
		return errBGPOptions
	}
	req.Header.Set("User-Agent", f.bgpToolsAgent)
	client := http.Client{Timeout: f.httpTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: download failed", errBGPData)
	}
	defer func() { _ = resp.Body.Close() }() // fail-silent-ok: read errors are checked by the parser
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: HTTP %d", errBGPData, resp.StatusCode)
	}
	tmp, err := os.CreateTemp(f.bgpToolsCache, ".download-*")
	if err != nil {
		return fmt.Errorf("stage cache: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // fail-silent-ok: renamed on success
	err = errors.Join(parse(io.TeeReader(resp.Body, tmp)), tmp.Close())
	if err != nil {
		return fmt.Errorf("validate download: %w", err)
	}
	err = os.Rename(tmp.Name(), path)
	if err != nil {
		return fmt.Errorf("publish cache: %w", err)
	}
	return nil
}

func bgpToolsExtras(ctx context.Context, f cliFlags, v4, v6 []netip.Prefix) ([]netip.Prefix, error) {
	if f.bgpToolsASNs == "" && !f.bgpToolsMerge && f.bgpToolsOutput == "" && f.bgpToolsAgent == "" && f.bgpToolsCache == "" {
		return nil, nil
	}
	want, err := selectedASNs(f)
	if err != nil {
		return nil, err
	}
	err = cachedBGP(ctx, f, "asns.csv", 24*time.Hour, func(r io.Reader) error { return checkASNs(r, want) })
	if err != nil {
		return nil, err
	}
	var table []netip.Prefix
	err = cachedBGP(ctx, f, "table.jsonl", 2*time.Hour, func(r io.Reader) error {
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
		len(f.bgpToolsAgent) > 256 || !contact || strings.ContainsAny(f.bgpToolsAgent, "\r\n") ||
		len(f.bgpToolsASNs) > 4096 || f.httpTimeout < 0 {
		return nil, errBGPOptions
	}
	if f.bgpToolsOutput != "" {
		for _, path := range []string{f.frrConf, f.cacheFile, f.extrasV4File, f.extrasV6File, filepath.Join(f.bgpToolsCache, "asns.csv"), filepath.Join(f.bgpToolsCache, "table.jsonl")} {
			if filepath.Clean(path) == filepath.Clean(f.bgpToolsOutput) {
				return nil, errBGPOptions
			}
		}
	}
	want := make(map[uint32]bool)
	for value := range strings.SplitSeq(f.bgpToolsASNs, ",") {
		n, err := parseASN(value)
		if err != nil {
			return nil, errBGPOptions
		}
		want[n] = true
	}
	return want, nil
}

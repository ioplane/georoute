package providers

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/provenance"
)

const (
	// DefaultRIRMirrorTemplate serves all 5 RIR extended delegated files over HTTPS.
	DefaultRIRMirrorTemplate = "https://ftp.ripe.net/pub/stats/%s/delegated-%s-extended-latest"
	rirCacheTTL              = 24 * time.Hour
	rirMinFields             = 7
	maxRIRASNRange           = 1_000_000
	maxRIRLineLen            = 4096
)

// AllRIRNames returns the five Regional Internet Registry identifiers.
func AllRIRNames() []string {
	return []string{"ripencc", "arin", "apnic", "lacnic", "afrinic"}
}

// RIRConfig configures ingestion of one or more RIR extended delegated files.
type RIRConfig struct {
	TargetCountry string
	URLsOrPaths   []string
	Registries    []string
	CacheTTL      time.Duration
}

// FetchRIR downloads or opens the selected RIR extended delegated statistics
// files and extracts allocated/assigned IPv4, IPv6, and ASN records.
func FetchRIR(ctx context.Context, fetcher *Fetcher, cfg RIRConfig) (*Snapshot, error) {
	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = rirCacheTTL
	}
	sources, err := resolveRIRSourceList(cfg)
	if err != nil {
		return nil, err
	}

	snap := NewSnapshot()
	for _, src := range sources {
		spec := RequestSpec{URLOrPath: src, CacheKey: "rir", CacheTTL: ttl}
		sub, parseErr := fetchParsed(ctx, fetcher, spec, OpenMaybeGzipFile, func(r io.Reader) (*Snapshot, error) {
			return parseRIRDelegated(r, cfg.TargetCountry, fetcher.Passes)
		})
		if parseErr != nil {
			return nil, parseErr
		}
		snap.Merge(sub)
		if fetcher.Passes != nil {
			if err = snap.CheckSelection(); err != nil {
				return nil, err
			}
		}
	}

	return snap, nil
}

func resolveRIRSourceList(cfg RIRConfig) ([]string, error) {
	if len(cfg.URLsOrPaths) > 0 {
		out := make([]string, 0, len(cfg.URLsOrPaths))
		for _, item := range cfg.URLsOrPaths {
			trimmed := strings.TrimSpace(item)
			if trimmed != "" {
				out = append(out, trimmed)
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("%w: empty RIR source list", ErrConfig)
		}

		return out, nil
	}
	regs := cfg.Registries
	if len(regs) == 0 {
		regs = AllRIRNames()
	}
	urls := make([]string, 0, len(regs))
	for _, raw := range regs {
		reg := strings.ToLower(strings.TrimSpace(raw))
		switch reg {
		case "ripencc", "arin", "apnic", "lacnic", "afrinic":
			urls = append(urls, fmt.Sprintf(DefaultRIRMirrorTemplate, reg, reg))
		default:
			return nil, fmt.Errorf("%w: unknown RIR %q", ErrConfig, raw)
		}
	}

	return urls, nil
}

// ParseRIRDelegated parses an NRO Extended Delegated Statistics stream.
func ParseRIRDelegated(r io.Reader, targetCountry string) (*Snapshot, error) {
	return parseRIRDelegated(r, targetCountry, nil)
}

func parseRIRDelegated(r io.Reader, targetCountry string, passes *Passes) (*Snapshot, error) {
	snap := NewStreamSnapshot(passes)
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, maxRIRLineLen+2), maxRIRLineLen+2)

	counts := rirCounts{declared: make(map[string]uint64), actual: make(map[string]uint64)}
	validRecords := 0
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		matched, err := counts.parseLine(line, targetCountry, snap)
		if err != nil {
			return nil, fmt.Errorf("rir line %d: %w", lineNo, err)
		}
		if matched {
			validRecords++
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%w: scan RIR delegated: %w", ErrFormat, err)
	}
	if err := counts.validate(); err != nil {
		return nil, err
	}
	if validRecords == 0 {
		return nil, fmt.Errorf("%w: zero allocated/assigned RIR records found", ErrFormat)
	}

	return snap, nil
}

type rirCounts struct {
	declared map[string]uint64
	actual   map[string]uint64
	registry string
}

func (c *rirCounts) validate() error {
	_, header := c.declared["total"]
	for kind := range c.actual {
		if _, declared := c.declared[kind]; header && !declared {
			return fmt.Errorf("%w: missing RIR %s summary", ErrFormat, kind)
		}
	}
	for kind, want := range c.declared {
		if c.actual[kind] != want {
			return fmt.Errorf("%w: RIR %s count %d, want %d", ErrFormat, kind, c.actual[kind], want)
		}
	}

	return nil
}

func (c *rirCounts) parseLine(line, targetCountry string, snap *Snapshot) (bool, error) {
	parts := strings.Split(line, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	if parts[0] == "2" || parts[0] == "2.3" {
		return false, c.parseHeader(parts)
	}
	if len(parts) < rirMinFields-1 || !c.validRegistry(parts[0]) {
		return false, fmt.Errorf("%w: invalid RIR record", ErrFormat)
	}
	if parts[5] == "summary" || (len(parts) >= rirMinFields && parts[5] == "" && parts[6] == "summary") {
		return false, c.parseSummary(parts)
	}
	if len(parts) < rirMinFields || !validRIRRecordDate(parts[5]) {
		return false, fmt.Errorf("%w: invalid RIR record or date", ErrFormat)
	}

	matched, err := consumeRIRRecord(parts, targetCountry, snap)
	if err != nil {
		return false, err
	}
	// Each data row counts once, including reserved ranges and multi-ASN allocations.
	c.actual["total"]++
	c.actual[parts[2]]++

	return matched, nil
}

func (c *rirCounts) validRegistry(name string) bool {
	if c.registry != "" {
		return strings.EqualFold(name, c.registry)
	}

	return slices.Contains(AllRIRNames(), strings.ToLower(name))
}

func validRIRRecordDate(value string) bool {
	switch value {
	case "", "00000000", "0000/00/00":
		return true
	default:
		return validRIRDate(value)
	}
}

func validRIRDate(value string) bool {
	date, err := time.Parse("20060102", value)

	return err == nil && date.Year() > 0
}

var rirUTCOffset = regexp.MustCompile(`^[+-]([01][0-9]|2[0-3])[0-5][0-9]$`)

func (c *rirCounts) parseHeader(parts []string) error {
	if len(c.actual) != 0 || len(c.declared) != 0 || len(parts) != rirMinFields || !c.validRegistry(parts[1]) ||
		!validRIRDate(parts[4]) || !validRIRDate(parts[5]) || parts[4] > parts[5] || !rirUTCOffset.MatchString(parts[6]) {
		return fmt.Errorf("%w: invalid RIR header", ErrFormat)
	}
	if _, err := strconv.ParseUint(parts[2], asnDecBase, 64); err != nil {
		return fmt.Errorf("%w: invalid RIR serial", ErrFormat)
	}

	if err := c.declare("total", parts[3]); err != nil {
		return err
	}
	c.registry = parts[1]

	return nil
}

func (c *rirCounts) parseSummary(parts []string) error {
	if (parts[1] != "*" && parts[1] != "") || parts[3] != "*" ||
		(parts[2] != "asn" && parts[2] != "ipv4" && parts[2] != "ipv6") {
		return fmt.Errorf("%w: invalid RIR summary", ErrFormat)
	}

	return c.declare(parts[2], parts[4])
}

func (c *rirCounts) declare(kind, raw string) error {
	count, err := strconv.ParseUint(raw, asnDecBase, 64)
	_, duplicate := c.declared[kind]
	if err != nil || duplicate {
		return fmt.Errorf("%w: invalid or duplicate RIR %s count", ErrFormat, kind)
	}
	c.declared[kind] = count

	return nil
}

func consumeRIRRecord(parts []string, targetCountry string, snap *Snapshot) (bool, error) {
	cc := strings.ToUpper(parts[1])
	switch strings.ToLower(parts[6]) {
	case "allocated", "assigned":
		if !IsExternalCountryCode(cc) {
			return false, fmt.Errorf("%w: invalid RIR country", ErrFormat)
		}
	case "available", "reserved", "legacy":
		if cc != "" && cc != provenance.UnallocatedCountry && !IsExternalCountryCode(cc) {
			return false, fmt.Errorf("%w: invalid RIR sentinel country", ErrFormat)
		}
		// Validate unallocated ranges without expanding them into the snapshot.
		cc = ""
	default:
		return false, fmt.Errorf("%w: invalid RIR status", ErrFormat)
	}
	if parts[2] == "asn" {
		return cc != "", consumeRIRASN(cc, parts[3], parts[4], snap)
	}
	effective, ok := EffectiveCountry(cc, targetCountry)
	switch parts[2] {
	case "ipv4":
		return ok, consumeRIRIPv4(effective, parts[3], parts[4], snap)
	case "ipv6":
		return ok, consumeRIRIPv6(effective, parts[3], parts[4], snap)
	default:
		return false, fmt.Errorf("%w: invalid RIR resource type", ErrFormat)
	}
}

func consumeRIRASN(cc, startStr, countStr string, snap *Snapshot) error {
	start, err1 := strconv.ParseUint(strings.TrimSpace(startStr), asnDecBase, asnBits32)
	count, err2 := strconv.ParseUint(strings.TrimSpace(countStr), asnDecBase, asnBits32)
	if err1 != nil || err2 != nil || count == 0 || start+count-1 > uint64(^uint32(0)) {
		return fmt.Errorf("%w: invalid RIR ASN range", ErrFormat)
	}
	if cc == "" {
		return nil
	}
	if start == 0 || count > maxRIRASNRange {
		return fmt.Errorf("%w: invalid RIR ASN range %s+%s", ErrFormat, startStr, countStr)
	}
	for n := range count {
		//nolint:gosec // Bounded to <= ^uint32(0) above.
		asn := uint32(start + n)
		if err := snap.recordStreamASN(asn, ASNMeta{Country: cc, Provider: provenance.ProviderUnknown}); err != nil {
			return err
		}
	}

	return nil
}

func consumeRIRIPv4(effCC, startStr, countStr string, snap *Snapshot) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(startStr))
	if err != nil || !addr.Is4() {
		return fmt.Errorf("%w: invalid RIR IPv4 start %q", ErrFormat, startStr)
	}
	count, err := strconv.ParseUint(strings.TrimSpace(countStr), asnDecBase, 64)
	if err != nil || count == 0 {
		return fmt.Errorf("%w: invalid RIR IPv4 count %q", ErrFormat, countStr)
	}
	b := addr.As4()
	start := uint64(binary.BigEndian.Uint32(b[:]))
	if count-1 > maxIPv4U64-start {
		return fmt.Errorf("%w: RIR IPv4 range overflow %s+%s", ErrFormat, startStr, countStr)
	}
	end := u64ToIPv4(start + count - 1)
	prefixes, err := rangePrefixes(addr, end)
	if err != nil {
		return err
	}
	if effCC == "" {
		return nil
	}
	for _, p := range prefixes {
		if emitErr := snap.Observe(provenance.Observation{
			Prefix:  p,
			Source:  provenance.SourceRIR,
			Country: effCC,
			Policy:  provenance.Policy201,
		}); emitErr != nil {
			return emitErr
		}
	}

	return nil
}

func consumeRIRIPv6(effCC, startStr, prefixLenStr string, snap *Snapshot) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(startStr))
	if err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
		return fmt.Errorf("%w: invalid RIR IPv6 start %q", ErrFormat, startStr)
	}
	bits, err := strconv.ParseUint(strings.TrimSpace(prefixLenStr), asnDecBase, 8)
	if err != nil || bits == 0 || bits > 128 {
		return fmt.Errorf("%w: invalid RIR IPv6 length %q", ErrFormat, prefixLenStr)
	}
	p := netip.PrefixFrom(addr, int(bits))
	if p != p.Masked() {
		return fmt.Errorf("%w: noncanonical RIR IPv6 %s/%d", ErrFormat, startStr, bits)
	}
	if effCC == "" {
		return nil
	}

	return snap.Observe(provenance.Observation{
		Prefix:  p,
		Source:  provenance.SourceRIR,
		Country: effCC,
		Policy:  provenance.Policy201,
	})
}

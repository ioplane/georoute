package providers

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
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
	for idx, src := range sources {
		cacheKey := fmt.Sprintf("rir-%d-%s.txt", idx, sanitizeCacheName(src))
		path, cleanupFile, openErr := fetcher.Open(ctx, RequestSpec{
			URLOrPath: src,
			CacheKey:  cacheKey,
			CacheTTL:  ttl,
		})
		if openErr != nil {
			return nil, openErr
		}
		r, closeStream, gzErr := OpenMaybeGzipFile(path)
		if gzErr != nil {
			cleanupFile()

			return nil, gzErr
		}
		subSnap, parseErr := ParseRIRDelegated(r, cfg.TargetCountry)
		closeStream()
		cleanupFile()
		if parseErr != nil {
			return nil, parseErr
		}
		snap.Merge(subSnap)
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

func sanitizeCacheName(src string) string {
	for _, reg := range AllRIRNames() {
		if strings.Contains(strings.ToLower(src), reg) {
			return reg
		}
	}

	return "custom"
}

// ParseRIRDelegated parses an NRO Extended Delegated Statistics stream.
func ParseRIRDelegated(r io.Reader, targetCountry string) (*Snapshot, error) {
	snap := NewSnapshot()
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, maxRIRLineLen+2), maxRIRLineLen+2)

	validRecords := 0
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < rirMinFields {
			continue
		}
		// Skip version header ("2|ripencc|...") and summary lines ("ripencc|*|ipv4|*|73103|summary").
		if parts[1] == "*" || parts[5] == "summary" || parts[2] == "summary" || parts[6] == "summary" {
			continue
		}
		status := strings.ToLower(strings.TrimSpace(parts[6]))
		if status != "allocated" && status != "assigned" {
			continue
		}
		matched, err := consumeRIRRecord(parts, targetCountry, snap)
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
	if validRecords == 0 {
		return nil, fmt.Errorf("%w: zero allocated/assigned RIR records found", ErrFormat)
	}

	return snap, nil
}

func consumeRIRRecord(parts []string, targetCountry string, snap *Snapshot) (bool, error) {
	rawCC := strings.ToUpper(strings.TrimSpace(parts[1]))
	if len(rawCC) != 2 || rawCC == "ZZ" {
		return false, nil
	}
	recType := strings.ToLower(strings.TrimSpace(parts[2]))
	switch recType {
	case "asn":
		return true, consumeRIRASN(rawCC, parts[3], parts[4], snap)
	case "ipv4":
		effCC, ok := EffectiveCountry(rawCC, targetCountry)
		if !ok {
			return false, nil
		}

		return true, consumeRIRIPv4(effCC, parts[3], parts[4], snap)
	case "ipv6":
		effCC, ok := EffectiveCountry(rawCC, targetCountry)
		if !ok {
			return false, nil
		}

		return true, consumeRIRIPv6(effCC, parts[3], parts[4], snap)
	default:
		return false, nil
	}
}

func consumeRIRASN(cc, startStr, countStr string, snap *Snapshot) error {
	start, err1 := strconv.ParseUint(strings.TrimSpace(startStr), asnDecBase, asnBits32)
	count, err2 := strconv.ParseUint(strings.TrimSpace(countStr), asnDecBase, asnBits32)
	if !validRIRASNRange(start, count, err1, err2) {
		return fmt.Errorf("%w: invalid RIR ASN range %s+%s", ErrFormat, startStr, countStr)
	}
	for n := range count {
		//nolint:gosec // Bounded to <= ^uint32(0) above.
		asn := uint32(start + n)
		if _, exists := snap.ASNs[asn]; !exists {
			snap.ASNs[asn] = ASNMeta{Country: cc, Provider: provenance.ProviderUnknown}
		}
	}

	return nil
}

func validRIRASNRange(start, count uint64, err1, err2 error) bool {
	if err1 != nil || err2 != nil || start == 0 || count == 0 || count > maxRIRASNRange {
		return false
	}

	return start+count-1 <= uint64(^uint32(0))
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
	startU32 := uint64(binary.BigEndian.Uint32(b[:]))
	endU32 := startU32 + count - 1
	if endU32 > maxIPv4U64 {
		return fmt.Errorf("%w: RIR IPv4 range overflow %s+%s", ErrFormat, startStr, countStr)
	}
	endAddr := u64ToIPv4(endU32)
	for _, p := range provenance.RangeToCIDRs(addr, endAddr) {
		if p.Bits() == 0 {
			return fmt.Errorf("%w: RIR default route forbidden", ErrFormat)
		}
		snap.Observations = append(snap.Observations, provenance.Observation{
			Prefix:  p,
			Source:  provenance.SourceRIR,
			Country: effCC,
			Policy:  provenance.Policy201,
		})
	}

	return nil
}

func consumeRIRIPv6(effCC, startStr, prefixLenStr string, snap *Snapshot) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(startStr))
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return fmt.Errorf("%w: invalid RIR IPv6 start %q", ErrFormat, startStr)
	}
	bitsLen, err := strconv.Atoi(strings.TrimSpace(prefixLenStr))
	if err != nil || bitsLen <= 0 || bitsLen > 128 {
		return fmt.Errorf("%w: invalid RIR IPv6 length %q", ErrFormat, prefixLenStr)
	}
	p := netip.PrefixFrom(addr, bitsLen)
	if p != p.Masked() {
		return fmt.Errorf("%w: noncanonical RIR IPv6 %s/%d", ErrFormat, startStr, bitsLen)
	}
	snap.Observations = append(snap.Observations, provenance.Observation{
		Prefix:  p,
		Source:  provenance.SourceRIR,
		Country: effCC,
		Policy:  provenance.Policy201,
	})

	return nil
}

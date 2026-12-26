package providers

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/ipintel"
	"github.com/ioplane/georoute/internal/provenance"
)

const (
	// DefaultIP2LocationDownloadURL is IP2Location's authenticated ZIP download endpoint.
	DefaultIP2LocationDownloadURL = "https://www.ip2location.com/download"
	// DefaultIP2LocationDBCode is the dual-stack IP2Location LITE country database code.
	DefaultIP2LocationDBCode = "DB1LITEIPV6"

	ip2locCacheTTL      = 7 * 24 * time.Hour
	ip2locMinCols       = 4
	ip2locProxyTypeCols = 5
	ipv4MappedPrefixHi  = uint64(0)
	ipv4MappedMinLo     = uint64(0xffff00000000)
	ipv4MappedMaxLo     = uint64(0xffffffffffff)
	maxUint128Bytes     = 16
	half128Bytes        = 8
)

// IP2LocationConfig configures IP2Location LITE (DB1) and IP2Proxy LITE (PX1/PX2) ingestion.
type IP2LocationConfig struct {
	Token         *ipintel.Token
	DownloadURL   string
	DBFileOrCode  string
	PXFileOrCode  string
	TargetCountry string
	CacheTTL      time.Duration
}

// FetchIP2Location loads IP2Location Country LITE and optional IP2Proxy LITE CSVs.
func FetchIP2Location(ctx context.Context, fetcher *Fetcher, cfg IP2LocationConfig) (*Snapshot, error) {
	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = ip2locCacheTTL
	}
	baseURL := strings.TrimSpace(cfg.DownloadURL)
	if baseURL == "" {
		baseURL = DefaultIP2LocationDownloadURL
	}

	snap := NewSnapshot()
	dbSpec := strings.TrimSpace(cfg.DBFileOrCode)
	if dbSpec == "" && cfg.PXFileOrCode == "" {
		dbSpec = DefaultIP2LocationDBCode
	}
	if dbSpec != "" {
		r, cleanup, err := openIP2LocationSource(ctx, fetcher, baseURL, dbSpec, cfg.Token, "ip2location-db.zip", ttl)
		if err != nil {
			return nil, redactProviderError(err, cfg.Token)
		}
		parseErr := ParseIP2LocationCSV(r, cfg.TargetCountry, false, snap)
		cleanup()
		if parseErr != nil {
			return nil, redactProviderError(parseErr, cfg.Token)
		}
	}

	pxSpec := strings.TrimSpace(cfg.PXFileOrCode)
	if pxSpec != "" {
		r, cleanup, err := openIP2LocationSource(ctx, fetcher, baseURL, pxSpec, cfg.Token, "ip2proxy-px.zip", ttl)
		if err != nil {
			return nil, redactProviderError(err, cfg.Token)
		}
		parseErr := ParseIP2LocationCSV(r, cfg.TargetCountry, true, snap)
		cleanup()
		if parseErr != nil {
			return nil, redactProviderError(parseErr, cfg.Token)
		}
	}

	return snap, nil
}

func openIP2LocationSource(
	ctx context.Context,
	fetcher *Fetcher,
	baseURL, fileOrCode string,
	tok *ipintel.Token,
	cacheKey string,
	ttl time.Duration,
) (io.Reader, func(), error) {
	src := fileOrCode
	if !isHTTPURL(fileOrCode) && !looksLikeFilePath(fileOrCode) {
		if tok == nil {
			return nil, nil, fmt.Errorf(
				"%w: ip2location download code %q requires --ip2location-token-file",
				ErrConfig,
				fileOrCode,
			)
		}
		u, err := url.Parse(baseURL)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: invalid ip2location base URL", ErrConfig)
		}
		q := u.Query()
		q.Set("file", fileOrCode)
		u.RawQuery = q.Encode()
		src, err = attachQueryToken(u.String(), "token", tok)
		if err != nil {
			return nil, nil, err
		}
	}

	path, cleanupFile, err := fetcher.Open(ctx, RequestSpec{
		URLOrPath: src,
		Token:     tok,
		CacheKey:  cacheKey,
		CacheTTL:  ttl,
	})
	if err != nil {
		return nil, nil, err
	}

	var (
		r           io.Reader
		closeStream func()
	)
	if strings.HasSuffix(strings.ToLower(path), ".csv") || strings.HasSuffix(strings.ToLower(path), ".csv.gz") {
		r, closeStream, err = OpenMaybeGzipFile(path)
	} else {
		r, closeStream, err = OpenZipSingleCSV(path)
	}
	if err != nil {
		cleanupFile()

		return nil, nil, err
	}

	return r, func() {
		closeStream()
		cleanupFile()
	}, nil
}

func looksLikeFilePath(s string) bool {
	return strings.ContainsAny(s, "/\\") ||
		strings.HasSuffix(strings.ToLower(s), ".zip") ||
		strings.HasSuffix(strings.ToLower(s), ".csv") ||
		strings.HasSuffix(strings.ToLower(s), ".gz")
}

// ParseIP2LocationCSV parses decimal-integer ip_from,ip_to rows from IP2Location
// DB1 (country) or IP2Proxy PX1/PX2 (proxy blocklist) CSV streams, automatically
// unmapping ::ffff:0:0/96 IPv4 rows embedded inside *IPV6.CSV archives.
func ParseIP2LocationCSV(r io.Reader, targetCountry string, isProxyFeed bool, snap *Snapshot) error {
	cr := NewStreamingCSVReader(r)
	isIPv6File := false
	rows := 0
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: ip2location row %d: %w", ErrFormat, rows+1, err)
		}
		if rows == 0 && len(rec) >= 2 && strings.EqualFold(strings.TrimPrefix(rec[0], "\ufeff"), "ip_from") {
			continue
		}
		if len(rec) < ip2locMinCols {
			return fmt.Errorf("%w: ip2location row %d has %d columns", ErrFormat, rows+1, len(rec))
		}
		rows++

		ccCol := rec[2]
		if isProxyFeed && len(rec) >= ip2locProxyTypeCols && len(strings.TrimSpace(rec[2])) == 3 {
			// PX2 schema: ip_from, ip_to, proxy_type (3 chars, e.g. VPN/TOR/PUB), country_code, country_name
			ccCol = rec[3]
		}
		ccTrim := strings.TrimSpace(ccCol)
		if ccTrim == "-" || ccTrim == "" {
			continue
		}

		if err := appendIP2LocationRow(rec[0], rec[1], ccTrim, targetCountry, isProxyFeed, &isIPv6File, snap); err != nil {
			return fmt.Errorf("ip2location row %d: %w", rows, err)
		}
	}
	if rows == 0 {
		return fmt.Errorf("%w: empty ip2location CSV", ErrFormat)
	}

	return nil
}

func appendIP2LocationRow(
	rawStart, rawEnd, ccRaw, targetCountry string,
	isProxyFeed bool,
	seenIPv6 *bool,
	snap *Snapshot,
) error {
	if !isProxyFeed {
		if _, ok := EffectiveCountry(ccRaw, targetCountry); !ok {
			return nil
		}
	}
	startAddr, endAddr, ok, err := decodeIP2LocationRange(rawStart, rawEnd, seenIPv6)
	if err != nil || !ok {
		return err
	}
	ps := provenance.RangeToCIDRs(startAddr, endAddr)
	if len(ps) == 0 {
		return fmt.Errorf("%w: empty ip2location range %q..%q", ErrFormat, rawStart, rawEnd)
	}
	for _, p := range ps {
		if p.Bits() == 0 {
			return fmt.Errorf("%w: default route range forbidden", ErrFormat)
		}
		if isProxyFeed {
			snap.Observations = append(snap.Observations, provenance.Observation{
				Prefix:   p,
				Source:   provenance.SourceIP2Proxy,
				Policy:   provenance.PolicyBlock,
				Provider: provenance.ProviderVPN,
			})

			continue
		}
		effCC, validCC := EffectiveCountry(ccRaw, targetCountry)
		if !validCC {
			continue
		}
		snap.Observations = append(snap.Observations, provenance.Observation{
			Prefix:  p,
			Source:  provenance.SourceIP2Location,
			Country: effCC,
			Policy:  provenance.Policy201,
		})
	}

	return nil
}

const maxIPv4U64 = uint64(0xffffffff)

func decodeIP2LocationRange(rawStart, rawEnd string, seenIPv6 *bool) (netip.Addr, netip.Addr, bool, error) {
	sHi, sLo, sBig, err := parseDecimalU128(rawStart)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, false, err
	}
	eHi, eLo, eBig, err := parseDecimalU128(rawEnd)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, false, err
	}
	if sBig || eBig {
		*seenIPv6 = true
	}

	return mapIP2LocationAddrs(sHi, sLo, eHi, eLo, *seenIPv6)
}

func mapIP2LocationAddrs(sHi, sLo, eHi, eLo uint64, isIPv6Stream bool) (netip.Addr, netip.Addr, bool, error) {
	if u128Greater(sHi, sLo, eHi, eLo) {
		return netip.Addr{}, netip.Addr{}, false, fmt.Errorf("%w: inverted ip2location range", ErrFormat)
	}
	// Unmap ::ffff:0:0/96 (281470681743360..281474976710655) embedded in *IPV6.CSV files.
	if overlapsIPv4MappedBlock(sHi, sLo, eHi, eLo) {
		if !isIPv4MappedU128(sHi, sLo) || !isIPv4MappedU128(eHi, eLo) {
			return netip.Addr{}, netip.Addr{}, false, fmt.Errorf(
				"%w: ip2location range spans ::ffff:0:0/96 boundary",
				ErrFormat,
			)
		}

		return u64ToIPv4(sLo - ipv4MappedMinLo), u64ToIPv4(eLo - ipv4MappedMinLo), true, nil
	}
	if !isIPv6Stream && sHi == 0 && eHi == 0 && eLo <= maxIPv4U64 {
		return u64ToIPv4(sLo), u64ToIPv4(eLo), true, nil
	}
	if sHi == 0 && eHi == 0 && eLo < ipv4MappedMinLo {
		return netip.Addr{}, netip.Addr{}, false, fmt.Errorf(
			"%w: deprecated ::/96 IPv4-compatible range in IPv6 stream",
			ErrFormat,
		)
	}

	return u128PairToIPv6(sHi, sLo), u128PairToIPv6(eHi, eLo), true, nil
}

func u128Greater(aHi, aLo, bHi, bLo uint64) bool {
	return aHi > bHi || (aHi == bHi && aLo > bLo)
}

func overlapsIPv4MappedBlock(sHi, sLo, eHi, eLo uint64) bool {
	startsAtOrBeforeMax := sHi == ipv4MappedPrefixHi && sLo <= ipv4MappedMaxLo
	endsAtOrAfterMin := eHi > ipv4MappedPrefixHi || eLo >= ipv4MappedMinLo

	return startsAtOrBeforeMax && endsAtOrAfterMin
}

func isIPv4MappedU128(hi, lo uint64) bool {
	return hi == ipv4MappedPrefixHi && lo >= ipv4MappedMinLo && lo <= ipv4MappedMaxLo
}

func u64ToIPv4(v uint64) netip.Addr {
	var b [4]byte
	//nolint:gosec // Callers bound v to 0..0xffffffff before invoking u64ToIPv4.
	binary.BigEndian.PutUint32(b[:], uint32(v))

	return netip.AddrFrom4(b)
}

func parseDecimalU128(raw string) (uint64, uint64, bool, error) {
	trimmed := strings.TrimSpace(raw)
	var n big.Int
	if _, ok := n.SetString(trimmed, asnDecBase); !ok || n.Sign() < 0 || n.BitLen() > 128 {
		return 0, 0, false, fmt.Errorf("%w: invalid uint128 %q", ErrFormat, raw)
	}
	var buf [maxUint128Bytes]byte
	n.FillBytes(buf[:])
	hi := binary.BigEndian.Uint64(buf[:half128Bytes])
	lo := binary.BigEndian.Uint64(buf[half128Bytes:])

	return hi, lo, hi != 0 || lo > maxIPv4U64, nil
}

func u128PairToIPv6(hi, lo uint64) netip.Addr {
	var b [maxUint128Bytes]byte
	binary.BigEndian.PutUint64(b[:half128Bytes], hi)
	binary.BigEndian.PutUint64(b[half128Bytes:], lo)

	return netip.AddrFrom16(b)
}

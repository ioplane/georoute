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
	ip2ProxyPX10Cols    = 14
	ip2ProxyPX11Cols    = 15
	ip2ProxyPX12Cols    = 16
	ipv4MappedPrefixHi  = uint64(0)
	ipv4MappedMinLo     = uint64(0xffff00000000)
	ipv4MappedMaxLo     = uint64(0xffffffffffff)
	maxUint128Bytes     = 16
	half128Bytes        = 8
)

// IP2LocationConfig configures IP2Location LITE (DB1) and IP2Proxy (PX1–PX12) ingestion.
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

	snap := NewStreamSnapshot(fetcher.Passes)
	dbSpec := strings.TrimSpace(cfg.DBFileOrCode)
	pxSpec := strings.TrimSpace(cfg.PXFileOrCode)
	pxSchema, schemaErr := ip2ProxySchema(pxSpec)
	if schemaErr != nil {
		return nil, schemaErr
	}
	if dbSpec == "" && pxSpec == "" {
		dbSpec = DefaultIP2LocationDBCode
	}
	for _, source := range []struct {
		value  string
		key    string
		schema ip2Schema
	}{
		{dbSpec, "ip2location", ip2Schema{}},
		{pxSpec, "ip2proxy", pxSchema},
	} {
		if source.value == "" {
			continue
		}
		src, err := ip2LocationSource(baseURL, source.value, cfg.Token)
		if err != nil {
			return nil, redactProviderError(err, cfg.Token)
		}
		spec := RequestSpec{URLOrPath: src, Token: cfg.Token, CacheKey: source.key, CacheTTL: ttl}
		parse := snapshotParser(snap, func(r io.Reader, dst *Snapshot) error {
			return parseIP2LocationCSV(r, cfg.TargetCountry, source.schema, dst)
		})
		err = fetchStream(ctx, fetcher, spec, csvOpener(src), parse)
		if err != nil {
			return nil, redactProviderError(err, cfg.Token)
		}
	}

	return snap, nil
}

type ip2Schema struct {
	code    string
	columns int
	proxy   bool
	lite    bool
}

func ip2ProxySchema(fileOrCode string) (ip2Schema, error) {
	if fileOrCode == "" || isHTTPURL(fileOrCode) || IsDatabasePath(fileOrCode) {
		return ip2Schema{proxy: true}, nil
	}
	code, ipv6 := strings.CutSuffix(strings.ToUpper(fileOrCode), "IPV6")
	if !ipv6 {
		code = strings.TrimSuffix(code, "IPV4")
	}
	code, lite := strings.CutSuffix(code, "LITE")
	// PX10 adds residential coverage without changing the PX9 layout.
	columns := map[string]int{
		"PX1": ip2locMinCols, "PX2": ip2locProxyTypeCols, "PX3": 7, "PX4": 8,
		"PX5": 9, "PX6": 10, "PX7": 12, "PX8": 13,
		"PX9": ip2ProxyPX10Cols, "PX10": ip2ProxyPX10Cols, "PX11": ip2ProxyPX11Cols, "PX12": ip2ProxyPX12Cols,
	}
	width, ok := columns[code]
	if !ok {
		return ip2Schema{}, fmt.Errorf("%w: unsupported ip2proxy database code", ErrConfig)
	}

	return ip2Schema{code: code, columns: width, proxy: true, lite: lite}, nil
}

func (s ip2Schema) allowsProxyType(kind string, columns int) bool {
	switch kind {
	case "PUB", "TOR", "WEB":
		return true
	case "VPN", "DCH", "SES":
		return !s.lite
	case "RES":
		return !s.lite && columns >= ip2ProxyPX10Cols && s.code != "PX9"
	case "EPN", "CPN":
		return !s.lite && columns >= ip2ProxyPX11Cols
	case "AIC":
		return !s.lite && columns == ip2ProxyPX12Cols
	default:
		return false
	}
}

func ip2LocationSource(baseURL, fileOrCode string, tok *ipintel.Token) (string, error) {
	if isHTTPURL(fileOrCode) || IsDatabasePath(fileOrCode) {
		return fileOrCode, nil
	}
	if tok == nil {
		return "", fmt.Errorf("%w: ip2location download code requires --ip2location-token-file", ErrConfig)
	}
	u, err := url.Parse(baseURL)
	if err != nil || !isHTTPURL(baseURL) {
		return "", fmt.Errorf("%w: invalid ip2location base URL", ErrConfig)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", fmt.Errorf("%w: malformed ip2location query", ErrConfig)
	}
	q.Set("file", fileOrCode)
	u.RawQuery = q.Encode()

	return attachQueryToken(u.String(), tokenQueryParam, tok)
}

// IsDatabasePath distinguishes local IP2Location files from download codes.
func IsDatabasePath(s string) bool {
	return strings.ContainsAny(s, "/\\") ||
		strings.HasSuffix(strings.ToLower(s), ".zip") ||
		strings.HasSuffix(strings.ToLower(s), ".csv") ||
		strings.HasSuffix(strings.ToLower(s), ".gz")
}

// ParseIP2LocationCSV parses decimal-integer ip_from,ip_to rows from IP2Location
// DB1 (country) or IP2Proxy PX1–PX12 (proxy blocklist) CSV streams, automatically
// unmapping ::ffff:0:0/96 IPv4 rows embedded inside *IPV6.CSV archives.
func ParseIP2LocationCSV(r io.Reader, targetCountry string, isProxyFeed bool, snap *Snapshot) error {
	return parseIP2LocationCSV(r, targetCountry, ip2Schema{proxy: isProxyFeed}, snap)
}

func parseIP2LocationCSV(r io.Reader, targetCountry string, schema ip2Schema, snap *Snapshot) error {
	cr := NewStreamingCSVReader(r)
	cr.reader.FieldsPerRecord = schema.columns
	candidate := *snap
	var family int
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
		rows++
		ccCol, schemaErr := schema.country(rec)
		if schemaErr != nil {
			return fmt.Errorf("ip2location row %d: %w", rows, schemaErr)
		}
		rowErr := appendIP2LocationRow(rec[0], rec[1], ccCol, targetCountry, schema.proxy, &family, &candidate)
		if rowErr != nil {
			return fmt.Errorf("ip2location row %d: %w", rows, rowErr)
		}
	}
	if candidate.observationCount() == snap.observationCount() {
		return fmt.Errorf("%w: empty ip2location CSV", ErrFormat)
	}
	*snap = candidate

	return nil
}

func (s ip2Schema) country(rec []string) (string, error) {
	if len(rec) < ip2locMinCols {
		return "", fmt.Errorf("%w: short ip2location row", ErrFormat)
	}
	if !s.proxy || len(rec) == ip2locMinCols {
		return rec[2], nil
	}

	// PX2 adds proxy_type. PX3 adds region and city together, PX7 adds ASN and AS name.
	switch len(rec) {
	case ip2locProxyTypeCols, 7, 8, 9, 10, 12, 13, ip2ProxyPX10Cols, ip2ProxyPX11Cols, ip2ProxyPX12Cols:
		if !s.allowsProxyType(strings.TrimSpace(rec[2]), len(rec)) {
			return "", fmt.Errorf("%w: invalid ip2proxy proxy type", ErrFormat)
		}

		return rec[3], nil
	default:
		return "", fmt.Errorf("%w: unexpected ip2proxy column count %d", ErrFormat, len(rec))
	}
}

func appendIP2LocationRow(
	rawStart, rawEnd, ccRaw, targetCountry string,
	isProxyFeed bool,
	family *int,
	snap *Snapshot,
) error {
	startAddr, endAddr, err := decodeIP2LocationRange(rawStart, rawEnd, family)
	if err != nil {
		return err
	}
	ps, err := rangePrefixes(startAddr, endAddr)
	if err != nil {
		return err
	}
	cc := strings.TrimSpace(ccRaw)
	effCC, validCC := EffectiveCountry(cc, targetCountry)
	if cc == "-" {
		return nil
	}
	if !validCC {
		return fmt.Errorf("%w: invalid ip2location country", ErrFormat)
	}
	for _, p := range ps {
		if isProxyFeed {
			if emitErr := snap.Observe(provenance.Observation{
				Prefix:   p,
				Source:   provenance.SourceIP2Proxy,
				Policy:   provenance.PolicyBlock,
				Provider: provenance.ProviderVPN,
			}); emitErr != nil {
				return emitErr
			}

			continue
		}
		if emitErr := snap.Observe(provenance.Observation{
			Prefix:  p,
			Source:  provenance.SourceIP2Location,
			Country: effCC,
			Policy:  provenance.Policy201,
		}); emitErr != nil {
			return emitErr
		}
	}

	return nil
}

const maxIPv4U64 = uint64(0xffffffff)

func decodeIP2LocationRange(rawStart, rawEnd string, family *int) (netip.Addr, netip.Addr, error) {
	sHi, sLo, sBig, err := parseDecimalU128(rawStart)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	eHi, eLo, eBig, err := parseDecimalU128(rawEnd)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	width := 32
	if sBig || eBig {
		width = 128
	}
	if *family != 0 && *family != width {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("%w: mixed ip2location address families", ErrFormat)
	}
	*family = width

	return mapIP2LocationAddrs(sHi, sLo, eHi, eLo, sBig || eBig)
}

func mapIP2LocationAddrs(sHi, sLo, eHi, eLo uint64, isIPv6Stream bool) (netip.Addr, netip.Addr, error) {
	if u128Greater(sHi, sLo, eHi, eLo) {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("%w: inverted ip2location range", ErrFormat)
	}
	// Unmap ::ffff:0:0/96 (281470681743360..281474976710655) embedded in *IPV6.CSV files.
	if overlapsIPv4MappedBlock(sHi, sLo, eHi, eLo) {
		if !isIPv4MappedU128(sHi, sLo) || !isIPv4MappedU128(eHi, eLo) {
			return netip.Addr{}, netip.Addr{}, fmt.Errorf(
				"%w: ip2location range spans ::ffff:0:0/96 boundary",
				ErrFormat,
			)
		}

		return u64ToIPv4(sLo - ipv4MappedMinLo), u64ToIPv4(eLo - ipv4MappedMinLo), nil
	}
	if !isIPv6Stream {
		return u64ToIPv4(sLo), u64ToIPv4(eLo), nil
	}
	if sHi == 0 && eHi == 0 && eLo < ipv4MappedMinLo {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf(
			"%w: deprecated ::/96 IPv4-compatible range in IPv6 stream",
			ErrFormat,
		)
	}

	return u128PairToIPv6(sHi, sLo), u128PairToIPv6(eHi, eLo), nil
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
	const maxDigits = 39
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) > maxDigits || strings.HasPrefix(trimmed, "+") || strings.HasPrefix(trimmed, "-") {
		return 0, 0, false, fmt.Errorf("%w: invalid decimal range endpoint", ErrFormat)
	}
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

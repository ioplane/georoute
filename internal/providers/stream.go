package providers

import (
	"archive/zip"
	"bufio"
	"compress/gzip"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ioplane/georoute/internal/provenance"
)

const (
	maxDecompressedCSVBytes = 1024 << 20 // 1 GiB upper bound against decompression bombs
	gzipMagic0              = 0x1f
	gzipMagic1              = 0x8b
	asnDecBase              = 10
	asnBits32               = 32
	syntheticForeignCC      = provenance.SyntheticForeignCountry
)

// ASNMeta records autonomous system attributes learned from ASN feeds or catalogs.
type ASNMeta struct {
	Country  string
	Org      string
	Domain   string
	Provider provenance.ProviderType
}

// Snapshot collects normalized observations, discovered national ASNs, and DFZ
// active prefixes emitted by one or more provider adapters.
type Snapshot struct {
	ASNs         map[uint32]ASNMeta
	Observations []provenance.Observation
	DFZPrefixes  []netip.Prefix
}

// NewSnapshot initializes an empty provider Snapshot.
func NewSnapshot() *Snapshot {
	return &Snapshot{
		ASNs: make(map[uint32]ASNMeta),
	}
}

// Merge appends src into s, enriching ASN metadata when previously unknown.
func (s *Snapshot) Merge(src *Snapshot) {
	if src == nil {
		return
	}
	s.Observations = append(s.Observations, src.Observations...)
	s.DFZPrefixes = append(s.DFZPrefixes, src.DFZPrefixes...)
	for asn, meta := range src.ASNs {
		cur, exists := s.ASNs[asn]
		if !exists {
			s.ASNs[asn] = meta

			continue
		}
		if cur.Country == "" && meta.Country != "" {
			cur.Country = meta.Country
		}
		if (cur.Provider == "" || cur.Provider == provenance.ProviderUnknown) &&
			meta.Provider != "" && meta.Provider != provenance.ProviderUnknown {
			cur.Provider = meta.Provider
		}
		if cur.Org == "" && meta.Org != "" {
			cur.Org = meta.Org
		}
		if cur.Domain == "" && meta.Domain != "" {
			cur.Domain = meta.Domain
		}
		s.ASNs[asn] = cur
	}
}

// CountryASNs returns all ASNs whose registered or inferred country matches cc.
func (s *Snapshot) CountryASNs(cc string) map[uint32]provenance.ProviderType {
	want := strings.ToUpper(strings.TrimSpace(cc))
	out := make(map[uint32]provenance.ProviderType)
	for asn, meta := range s.ASNs {
		if meta.Country == want {
			pt := meta.Provider
			if pt == "" {
				pt = provenance.ProviderUnknown
			}
			out[asn] = pt
		}
	}

	return out
}

// IsExternalCountryCode reports whether cc is an uppercase ASCII alpha-2 code
// other than unallocated ("ZZ") and internal synthetic foreign ("OT").
func IsExternalCountryCode(cc string) bool {
	return len(cc) == 2 &&
		cc[0] >= 'A' && cc[0] <= 'Z' &&
		cc[1] >= 'A' && cc[1] <= 'Z' &&
		cc != provenance.UnallocatedCountry &&
		cc != provenance.SyntheticForeignCountry
}

// EffectiveCountry maps foreign countries to a compact synthetic code ("OT")
// when targetCountry is specified, preserving exact sweep-line carve-out
// semantics while rejecting untrusted "OT" or "ZZ" inputs.
func EffectiveCountry(rawCountry, targetCountry string) (string, bool) {
	cc := strings.ToUpper(strings.TrimSpace(rawCountry))
	if !IsExternalCountryCode(cc) {
		return "", false
	}
	if targetCountry != "" {
		targetCC := strings.ToUpper(strings.TrimSpace(targetCountry))
		if !IsExternalCountryCode(targetCC) {
			return "", false
		}
		if cc != targetCC {
			return syntheticForeignCC, true
		}
	}

	return cc, true
}

// ParseASNOptional parses an optional origin ASN ("AS64496" or "64496") into uint32.
// Blank or "-" returns (0, nil); malformed or RFC 7607 AS0 values fail closed with ErrFormat
// so corrupted ASN strings never coerce to 0 and bypass RFC 6811 RPKI origin checks.
func ParseASNOptional(raw string) (uint32, error) {
	return parseASNField(raw, false)
}

// ParseASNCatalogOptional parses an optional ASN in ASN-to-organization catalog rows,
// allowing explicit "0"/"AS0" gap markers as (0, nil) while rejecting malformed strings.
func ParseASNCatalogOptional(raw string) (uint32, error) {
	return parseASNField(raw, true)
}

func parseASNField(raw string, allowZeroGap bool) (uint32, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "-" {
		return 0, nil
	}
	if len(trimmed) >= 2 && strings.EqualFold(trimmed[:2], "as") {
		trimmed = trimmed[2:]
	}
	if trimmed == "" {
		return 0, fmt.Errorf("%w: invalid ASN %q", ErrFormat, raw)
	}
	for i := range len(trimmed) {
		if trimmed[i] < '0' || trimmed[i] > '9' {
			return 0, fmt.Errorf("%w: invalid ASN %q", ErrFormat, raw)
		}
	}
	n, err := strconv.ParseUint(trimmed, asnDecBase, asnBits32)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid ASN %q: %w", ErrFormat, raw, err)
	}
	if n == 0 && !allowZeroGap {
		return 0, fmt.Errorf("%w: AS0 is not a valid routable origin ASN (%q)", ErrFormat, raw)
	}

	return uint32(n), nil
}

// OpenMaybeGzipFile opens path and transparently decompresses gzip streams with
// a strict decompressed byte cap.
func OpenMaybeGzipFile(path string) (io.Reader, func(), error) {
	f, err := OpenReadNoFollow(path)
	if err != nil {
		return nil, nil, err
	}
	br := bufio.NewReaderSize(f, 64*1024)
	magic, peekErr := br.Peek(2)
	if peekErr == nil && len(magic) == 2 && magic[0] == gzipMagic0 && magic[1] == gzipMagic1 {
		gz, gzErr := gzip.NewReader(br)
		if gzErr != nil {
			closeQuietly(f)

			return nil, nil, fmt.Errorf("%w: gzip header in %s: %w", ErrFormat, filepath.Base(path), gzErr)
		}
		limited := &boundedReadVerifier{r: gz, limit: maxDecompressedCSVBytes}

		return limited, func() {
			closeQuietly(gz)
			closeQuietly(f)
		}, nil
	}
	limited := &boundedReadVerifier{r: br, limit: maxDecompressedCSVBytes}

	return limited, func() { closeQuietly(f) }, nil
}

// OpenZipSingleCSV opens a ZIP archive on disk, selects the first safe .csv
// entry, and returns a size-bounded reader.
func OpenZipSingleCSV(path string) (io.Reader, func(), error) {
	f, err := OpenReadNoFollow(path)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		closeQuietly(f)

		return nil, nil, fmt.Errorf("%w: stat zip %s", ErrFormat, filepath.Base(path))
	}
	zr, err := zip.NewReader(f, info.Size())
	if err != nil {
		closeQuietly(f)

		return nil, nil, fmt.Errorf("%w: open zip %s: %w", ErrFormat, filepath.Base(path), err)
	}
	for _, entry := range zr.File {
		cleanName := filepath.Clean(entry.Name)
		if entry.Mode()&os.ModeSymlink != 0 || strings.HasPrefix(cleanName, "..") || filepath.IsAbs(cleanName) {
			closeQuietly(f)

			return nil, nil, fmt.Errorf("%w: unsafe zip entry %q", ErrFormat, entry.Name)
		}
		if !strings.HasSuffix(strings.ToLower(cleanName), ".csv") {
			continue
		}
		if entry.UncompressedSize64 > uint64(maxDecompressedCSVBytes) {
			closeQuietly(f)

			return nil, nil, fmt.Errorf("%w: zip entry %q exceeds %d bytes", ErrFormat, entry.Name, maxDecompressedCSVBytes)
		}
		rc, openErr := entry.Open()
		if openErr != nil {
			closeQuietly(f)

			return nil, nil, fmt.Errorf("%w: open zip entry %q: %w", ErrFormat, entry.Name, openErr)
		}
		limited := &boundedReadVerifier{r: rc, limit: maxDecompressedCSVBytes}

		return limited, func() {
			closeQuietly(rc)
			closeQuietly(f)
		}, nil
	}
	closeQuietly(f)

	return nil, nil, fmt.Errorf("%w: no .csv entry in %s", ErrFormat, filepath.Base(path))
}

type boundedReadVerifier struct {
	r     io.Reader
	read  int64
	limit int64
}

func (b *boundedReadVerifier) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.read += int64(n)
	if b.read > b.limit {
		return 0, fmt.Errorf("%w: decompressed stream exceeds %d bytes", ErrFormat, b.limit)
	}
	if errors.Is(err, io.EOF) {
		return n, io.EOF
	}
	if err != nil {
		return n, fmt.Errorf("stream read: %w", err)
	}

	return n, nil
}

// NewStreamingCSVReader returns a configured RFC 4180 CSV reader that reuses
// record slices to avoid per-row allocations on million-row dumps.
func NewStreamingCSVReader(r io.Reader) *csv.Reader {
	cr := csv.NewReader(r)
	cr.ReuseRecord = true
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = false

	return cr
}

// ParseNetworkOrRange parses a canonical CIDR ("192.0.2.0/24"), a single host
// IP without prefix length ("1.0.168.172" -> /32, "2001:db8::1" -> /128, as
// emitted by IPinfo Lite), or a start/end IP pair into canonical prefixes.
func ParseNetworkOrRange(networkCol, startCol, endCol string) ([]netip.Prefix, error) {
	if trimmedNet := strings.TrimSpace(networkCol); trimmedNet != "" {
		p, err := parseNetworkOrHostPrefix(trimmedNet)
		if err != nil {
			return nil, err
		}

		return []netip.Prefix{p}, nil
	}
	start, errA := netip.ParseAddr(strings.TrimSpace(startCol))
	end, errB := netip.ParseAddr(strings.TrimSpace(endCol))
	if errA != nil || errB != nil || start.Is4In6() || end.Is4In6() {
		return nil, fmt.Errorf("%w: invalid IP range %q..%q", ErrFormat, startCol, endCol)
	}
	ps := provenance.RangeToCIDRs(start, end)
	for _, p := range ps {
		if p.Bits() == 0 {
			return nil, fmt.Errorf("%w: default route range forbidden", ErrFormat)
		}
	}
	if len(ps) == 0 {
		return nil, fmt.Errorf("%w: inverted IP range %q..%q", ErrFormat, startCol, endCol)
	}

	return ps, nil
}

func parseNetworkOrHostPrefix(trimmedNet string) (netip.Prefix, error) {
	if !strings.ContainsRune(trimmedNet, '/') {
		addr, addrErr := netip.ParseAddr(trimmedNet)
		if addrErr != nil || addr.Is4In6() {
			return netip.Prefix{}, fmt.Errorf("%w: invalid host IP %q", ErrFormat, trimmedNet)
		}

		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	p, err := netip.ParsePrefix(trimmedNet)
	if err != nil || p != p.Masked() || p.Addr().Is4In6() || p.Bits() == 0 {
		return netip.Prefix{}, fmt.Errorf("%w: invalid CIDR %q", ErrFormat, trimmedNet)
	}

	return p, nil
}

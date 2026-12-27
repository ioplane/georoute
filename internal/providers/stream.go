package providers

import (
	"archive/zip"
	"bufio"
	"cmp"
	"compress/gzip"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/ioplane/georoute/internal/provenance"
)

const (
	maxDecompressedCSVBytes = 1024 << 20 // 1 GiB upper bound against decompression bombs
	maxCSVRecordBytes       = 64 << 10
	gzipMagic0              = 0x1f
	gzipMagic1              = 0x8b
	asnDecBase              = 10
	asnBits32               = 32
	syntheticForeignCC      = provenance.SyntheticForeignCountry
)

// ASNMeta records autonomous system attributes learned from ASN feeds or catalogs.
type ASNMeta struct {
	Country          string
	Org              string
	Domain           string
	Provider         provenance.ProviderType
	ProviderConflict bool
}

// ConflictsWith reports whether merging the classifications would leave a conflict.
func (m ASNMeta) ConflictsWith(other ASNMeta) bool {
	a := cmp.Or(m.Provider, provenance.ProviderUnknown)
	b := cmp.Or(other.Provider, provenance.ProviderUnknown)

	return m.ProviderConflict || other.ProviderConflict ||
		(a != b && a != provenance.ProviderUnknown && b != provenance.ProviderUnknown)
}

type asnCountry struct {
	country string
	asn     uint32
}

// Snapshot collects normalized observations, discovered national ASNs, and DFZ
// routes emitted by one or more provider adapters.
type Snapshot struct {
	passes              *Passes
	ASNs                map[uint32]ASNMeta
	additionalCountries map[asnCountry]struct{}
	Observations        []provenance.Observation
	DFZRoutes           []provenance.DFZRoute
	observed            int
	routes              int
	seenASN             bool
}

// NewSnapshot initializes an empty provider Snapshot.
func NewSnapshot() *Snapshot {
	return &Snapshot{
		ASNs:                make(map[uint32]ASNMeta),
		additionalCountries: make(map[asnCountry]struct{}),
	}
}

// RecordASNInfo retains conflicting classifications even across repeated rows.
func (s *Snapshot) RecordASNInfo(asn uint32, meta ASNMeta) {
	cur := s.ASNs[asn]
	cur.ProviderConflict = cur.ConflictsWith(meta)
	if cur.ProviderConflict {
		cur.Provider = provenance.ProviderUnknown
	} else if cur.Provider == "" || cur.Provider == provenance.ProviderUnknown {
		cur.Provider = cmp.Or(meta.Provider, provenance.ProviderUnknown)
	}
	cur.Org = cmp.Or(cur.Org, meta.Org)
	cur.Domain = cmp.Or(cur.Domain, meta.Domain)
	cur.Country = cmp.Or(cur.Country, meta.Country)
	if meta.Country != "" && meta.Country != cur.Country {
		s.additionalCountries[asnCountry{meta.Country, asn}] = struct{}{}
	}
	s.ASNs[asn] = cur
}

// Merge appends src into s, enriching ASN metadata when previously unknown.
func (s *Snapshot) Merge(src *Snapshot) {
	if src == nil {
		return
	}
	s.Observations = append(s.Observations, src.Observations...)
	s.DFZRoutes = append(s.DFZRoutes, src.DFZRoutes...)
	for asn, meta := range src.ASNs {
		s.RecordASNInfo(asn, meta)
	}
	maps.Copy(s.additionalCountries, src.additionalCountries)
}

// EnrichmentASNs includes all catalog ASNs and observation origins before BGP selection.
func (s *Snapshot) EnrichmentASNs() []uint32 {
	ids := make(map[uint32]struct{}, len(s.ASNs))
	for asn := range s.ASNs {
		ids[asn] = struct{}{}
	}
	for _, obs := range s.Observations {
		if obs.OriginASN != 0 {
			ids[obs.OriginASN] = struct{}{}
		}
	}

	return slices.Collect(maps.Keys(ids))
}

// CountryASNs returns all ASNs whose registered or inferred country matches cc.
func (s *Snapshot) CountryASNs(cc string) map[uint32]provenance.ProviderType {
	want := strings.ToUpper(strings.TrimSpace(cc))
	out := make(map[uint32]provenance.ProviderType)
	for asn, meta := range s.ASNs {
		_, additional := s.additionalCountries[asnCountry{want, asn}]
		if meta.Country == want || additional {
			out[asn] = cmp.Or(meta.Provider, provenance.ProviderUnknown)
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

func parseOptionalCountry(raw string) (string, error) {
	cc := strings.TrimSpace(raw)
	if cc == "" || cc == "-" {
		return "", nil
	}
	if !isASCIIAlphaPair(cc) {
		return "", fmt.Errorf("%w: invalid country code", ErrFormat)
	}
	cc = strings.ToUpper(cc)
	if cc == provenance.UnallocatedCountry {
		return "", nil
	}
	if !IsExternalCountryCode(cc) {
		return "", fmt.Errorf("%w: invalid country code", ErrFormat)
	}

	return cc, nil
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

// OpenMaybeGzipFile decompresses a verified stream with a strict byte cap.
func OpenMaybeGzipFile(f *io.SectionReader) (io.Reader, func(), error) {
	br := bufio.NewReaderSize(f, 64*1024)
	magic, peekErr := br.Peek(2)
	if peekErr == nil && len(magic) == 2 && magic[0] == gzipMagic0 && magic[1] == gzipMagic1 {
		gz, gzErr := gzip.NewReader(br)
		if gzErr != nil {
			return nil, nil, fmt.Errorf("%w: gzip header: %w", ErrFormat, gzErr)
		}
		limited := &boundedReadVerifier{r: gz, limit: maxDecompressedCSVBytes}

		return limited, func() { closeQuietly(gz) }, nil
	}
	limited := &boundedReadVerifier{r: br, limit: maxDecompressedCSVBytes}

	return limited, func() {}, nil
}

func csvOpener(src string) streamOpener {
	name := strings.TrimSuffix(strings.ToLower(stripQuery(src)), ".gz")
	if strings.HasSuffix(name, ".csv") {
		return OpenMaybeGzipFile
	}

	return OpenZipSingleCSV
}

// OpenZipSingleCSV validates all archive entries and opens the only CSV.
func OpenZipSingleCSV(f *io.SectionReader) (io.Reader, func(), error) {
	zr, err := zip.NewReader(f, f.Size())
	if err != nil {
		return nil, nil, fmt.Errorf("%w: open zip: %w", ErrFormat, err)
	}
	entry, err := singleCSV(zr)
	if err != nil {
		return nil, nil, err
	}
	rc, err := entry.Open()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: open zip CSV: %w", ErrFormat, err)
	}
	limited := &boundedReadVerifier{r: rc, limit: maxDecompressedCSVBytes}

	return limited, func() { closeQuietly(rc) }, nil
}

func singleCSV(zr *zip.Reader) (*zip.File, error) {
	var selected *zip.File
	remaining := uint64(maxDecompressedCSVBytes)
	for _, entry := range zr.File {
		name := entry.Name
		if !filepath.IsLocal(name) || strings.Contains(name, "\\") || entry.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: unsafe zip entry", ErrFormat)
		}
		if entry.UncompressedSize64 > remaining {
			return nil, fmt.Errorf("%w: zip exceeds %d bytes", ErrFormat, maxDecompressedCSVBytes)
		}
		remaining -= entry.UncompressedSize64
		if !strings.HasSuffix(strings.ToLower(name), ".csv") {
			if err := verifyZipEntry(entry); err != nil {
				return nil, err
			}

			continue
		}
		if selected != nil {
			return nil, fmt.Errorf("%w: multiple CSV entries in zip", ErrFormat)
		}
		selected = entry
	}
	if selected == nil {
		return nil, fmt.Errorf("%w: no CSV entry in zip", ErrFormat)
	}

	return selected, nil
}

func verifyZipEntry(entry *zip.File) error {
	rc, err := entry.Open()
	if err != nil {
		return fmt.Errorf("%w: open zip entry: %w", ErrFormat, err)
	}
	defer closeQuietly(rc)
	if _, err := io.Copy(io.Discard, &boundedReadVerifier{r: rc, limit: maxDecompressedCSVBytes}); err != nil {
		return fmt.Errorf("%w: read zip entry: %w", ErrFormat, err)
	}

	return nil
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

// StreamingCSVReader bounds the decompressed input and each logical CSV record.
type StreamingCSVReader struct {
	reader *csv.Reader
	buffer *bufio.Reader
	input  io.LimitedReader
	window io.LimitedReader
}

// NewStreamingCSVReader reuses record slices on million-row dumps.
func NewStreamingCSVReader(r io.Reader) *StreamingCSVReader {
	cr := &StreamingCSVReader{input: io.LimitedReader{R: r, N: maxDecompressedCSVBytes + 1}}
	cr.window.R = &cr.input
	cr.buffer = bufio.NewReader(&cr.window)
	cr.reader = csv.NewReader(cr.buffer)
	cr.reader.ReuseRecord = true
	cr.reader.FieldsPerRecord = -1

	return cr
}

// Skip only between records. The CSV parser owns all newlines inside quoted fields.
func (cr *StreamingCSVReader) skipBlankLines() error {
	cr.window.N = cr.input.N
	for {
		head, err := cr.buffer.Peek(len("\r\n"))
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("peek CSV record: %w", err)
		}
		switch {
		case head[0] == '\n':
			_, err = cr.buffer.Discard(1)
		case head[0] == '\r' && head[1] == '\n':
			_, err = cr.buffer.Discard(len("\r\n"))
		default:
			return nil
		}
		if err != nil {
			return fmt.Errorf("skip blank CSV line: %w", err)
		}
	}
}

// Read counts quoted newlines and bytes buffered ahead of the current record.
func (cr *StreamingCSVReader) Read() ([]string, error) {
	if err := cr.skipBlankLines(); err != nil {
		return nil, err
	}
	start := cr.reader.InputOffset()
	cr.window.N = maxCSVRecordBytes + 1 - int64(cr.buffer.Buffered())
	record, err := cr.reader.Read()
	if cr.reader.InputOffset()-start > maxCSVRecordBytes || cr.input.N == 0 {
		return nil, fmt.Errorf("%w: oversized CSV input or record", ErrFormat)
	}
	if errors.Is(err, io.EOF) {
		return nil, io.EOF
	}
	if err != nil {
		return nil, fmt.Errorf("read CSV record: %w", err)
	}

	return record, nil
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

	return rangePrefixes(start, end)
}

func rangePrefixes(start, end netip.Addr) ([]netip.Prefix, error) {
	ps := provenance.RangeToCIDRs(start, end)
	if len(ps) == 0 {
		return nil, fmt.Errorf("%w: inverted IP range %q..%q", ErrFormat, start, end)
	}
	for _, p := range ps {
		if p.Bits() == 0 {
			return nil, fmt.Errorf("%w: default route range forbidden", ErrFormat)
		}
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

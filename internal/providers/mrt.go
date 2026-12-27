package providers

import (
	"bufio"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/provenance"
)

const (
	// DefaultBGPKITBrokerURL queries BGPKIT Broker v3 for the latest collector RIB dumps.
	DefaultBGPKITBrokerURL = "https://api.bgpkit.com/v3/search"

	mrtCacheTTL             = 2 * time.Hour
	mrtHeaderLen            = 12
	mrtTypeTableDumpV2      = 13
	mrtSubPeerIndexTable    = 1
	mrtSubRIBIPv4Unicast    = 2
	mrtSubRIBIPv6Unicast    = 4
	maxMRTRecordBytes       = 16 << 20
	maxMRTDecompressedBytes = 2048 << 20
	bgpAttrExtLenBit        = 0x10
	bgpAttrTransitiveBit    = 0x40
	bgpAttrTypeASPath       = 2
	bgpAttrHeaderLen        = 3
	asPathSegSet            = 1
	asPathSegSequence       = 2
	asPathSegConfedSet      = 4
	asPathSegHeaderLen      = 2
	bzip2Magic0             = 'B'
	bzip2Magic1             = 'Z'
	bitsPerByte             = 8
	byteRoundUp             = 7
	fourByteASNLen          = 4
	ribEntryFixedHdrLen     = 8
	minPeerIndexTableBytes  = 8
	minRIBHeaderBytes       = 7
)

// MRTConfig configures RFC 6396 TABLE_DUMP_V2 RIB ingestion via direct URLs/files
// or BGPKIT Broker collector discovery (RouteViews / RIPE RIS).
type MRTConfig struct {
	TargetASNs    map[uint32]provenance.ProviderType
	BrokerURL     string
	TargetCountry string
	Sources       []string
	Collectors    []string
	CacheTTL      time.Duration
}

// FetchMRT downloads or opens MRT RIB dumps (discovering collector URLs through
// BGPKIT Broker when Collectors is set) and extracts DFZ routes and target-ASN observations.
func FetchMRT(ctx context.Context, fetcher *Fetcher, cfg MRTConfig) (*Snapshot, error) {
	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = mrtCacheTTL
	}
	sources := append([]string(nil), cfg.Sources...)
	if len(cfg.Collectors) > 0 {
		discovered, err := DiscoverBGPKITRIBs(ctx, fetcher, cfg.BrokerURL, cfg.Collectors)
		if err != nil {
			return nil, err
		}
		sources = append(sources, discovered...)
	}
	if len(sources) == 0 {
		return nil, fmt.Errorf("%w: no MRT sources or BGPKIT collectors specified", ErrConfig)
	}

	snap := NewSnapshot()
	for idx, rawSrc := range sources {
		src := strings.TrimSpace(rawSrc)
		if src == "" {
			continue
		}
		path, cleanupFile, err := fetcher.Open(ctx, RequestSpec{
			URLOrPath: src,
			CacheKey:  fmt.Sprintf("mrt-rib-%d-%s", idx, filepath.Base(src)),
			CacheTTL:  ttl,
		})
		if err != nil {
			return nil, err
		}
		r, closeStream, openErr := openMRTDecompressed(path)
		if openErr != nil {
			cleanupFile()

			return nil, openErr
		}
		sub, parseErr := ParseMRTTableDumpV2(r, cfg.TargetCountry, cfg.TargetASNs)
		closeStream()
		cleanupFile()
		if parseErr != nil {
			return nil, parseErr
		}
		snap.Merge(sub)
	}

	return snap, nil
}

// DiscoverBGPKITRIBs queries BGPKIT Broker v3 and returns the most recent RIB
// archive URL for each requested collector (e.g., "route-views2", "rrc00").
func DiscoverBGPKITRIBs(
	ctx context.Context,
	fetcher *Fetcher,
	brokerBase string,
	collectors []string,
) ([]string, error) {
	base := strings.TrimSpace(brokerBase)
	if base == "" {
		base = DefaultBGPKITBrokerURL
	}
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid BGPKIT broker URL", ErrConfig)
	}
	cleanCollectors := make([]string, 0, len(collectors))
	for _, c := range collectors {
		trimmed := strings.TrimSpace(c)
		if trimmed != "" {
			cleanCollectors = append(cleanCollectors, trimmed)
		}
	}
	if len(cleanCollectors) == 0 {
		return nil, fmt.Errorf("%w: empty collector list", ErrConfig)
	}
	q := u.Query()
	q.Set("collector_id", strings.Join(cleanCollectors, ","))
	q.Set("data_type", "rib")
	u.RawQuery = q.Encode()

	path, cleanup, err := fetcher.Open(ctx, RequestSpec{URLOrPath: u.String()})
	if err != nil {
		return nil, err
	}
	defer cleanup()

	rawFile, err := OpenReadNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer closeQuietly(rawFile)

	return decodeBGPKITResponse(rawFile, cleanCollectors)
}

func decodeBGPKITResponse(r io.Reader, wantCollectors []string) ([]string, error) {
	const bgpkitMaxResponseBytes = 16 << 20

	var payload struct {
		Data []struct {
			CollectorID string `json:"collector_id"`
			DataType    string `json:"data_type"`
			URL         string `json:"url"`
		} `json:"data"`
	}
	raw, err := io.ReadAll(io.LimitReader(r, bgpkitMaxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read BGPKIT response: %w", ErrDownload, err)
	}
	if len(raw) > bgpkitMaxResponseBytes {
		return nil, fmt.Errorf("%w: BGPKIT response exceeds %d bytes", ErrDownload, bgpkitMaxResponseBytes)
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("%w: decode BGPKIT JSON: %w", ErrFormat, err)
	}

	latestByCollector := make(map[string]string, len(wantCollectors))
	for _, item := range payload.Data {
		if item.DataType != "rib" || !strings.HasPrefix(item.URL, "https://") {
			continue
		}
		if _, exists := latestByCollector[item.CollectorID]; !exists {
			latestByCollector[item.CollectorID] = item.URL
		}
	}
	out := make([]string, 0, len(wantCollectors))
	for _, col := range wantCollectors {
		ribURL, ok := latestByCollector[col]
		if !ok {
			return nil, fmt.Errorf("%w: no HTTPS RIB found in BGPKIT for collector %q", ErrDownload, col)
		}
		out = append(out, ribURL)
	}

	return out, nil
}

func openMRTDecompressed(path string) (io.Reader, func(), error) {
	f, err := OpenReadNoFollow(path)
	if err != nil {
		return nil, nil, err
	}
	br := bufio.NewReaderSize(f, 64*1024)
	magic, peekErr := br.Peek(2)
	if peekErr == nil && len(magic) == 2 {
		if magic[0] == gzipMagic0 && magic[1] == gzipMagic1 {
			gz, gzErr := gzip.NewReader(br)
			if gzErr != nil {
				closeQuietly(f)

				return nil, nil, fmt.Errorf("%w: mrt gzip header: %w", ErrFormat, gzErr)
			}

			return &boundedReadVerifier{r: gz, limit: maxMRTDecompressedBytes}, func() {
				closeQuietly(gz)
				closeQuietly(f)
			}, nil
		}
		if magic[0] == bzip2Magic0 && magic[1] == bzip2Magic1 {
			bz := bzip2.NewReader(br)

			return &boundedReadVerifier{r: bz, limit: maxMRTDecompressedBytes}, func() {
				closeQuietly(f)
			}, nil
		}
	}

	return &boundedReadVerifier{r: br, limit: maxMRTDecompressedBytes}, func() { closeQuietly(f) }, nil
}

// ParseMRTTableDumpV2 streams an RFC 6396 TABLE_DUMP_V2 RIB dump, collecting all
// DFZ routes and emitting SourceBGPRPKI observations for prefixes
// originated by targetASNs.
func ParseMRTTableDumpV2(
	r io.Reader,
	targetCountry string,
	targetASNs map[uint32]provenance.ProviderType,
) (*Snapshot, error) {
	snap := NewSnapshot()
	cc := strings.ToUpper(strings.TrimSpace(targetCountry))
	var hdr [mrtHeaderLen]byte
	records := 0
	buf := make([]byte, 64*1024)

	for {
		_, err := io.ReadFull(r, hdr[:])
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: truncated MRT header at record %d: %w", ErrFormat, records, err)
		}
		recType := binary.BigEndian.Uint16(hdr[4:6])
		subType := binary.BigEndian.Uint16(hdr[6:8])
		bodyLen := binary.BigEndian.Uint32(hdr[8:12])
		if bodyLen > maxMRTRecordBytes {
			return nil, fmt.Errorf("%w: MRT record %d exceeds %d bytes", ErrFormat, records, maxMRTRecordBytes)
		}
		if int(bodyLen) > len(buf) {
			buf = make([]byte, bodyLen)
		}
		body := buf[:bodyLen]
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, fmt.Errorf("%w: truncated MRT body at record %d: %w", ErrFormat, records, err)
		}
		records++
		if recType != mrtTypeTableDumpV2 {
			continue
		}
		if err := consumeTableDumpV2Record(subType, body, cc, targetASNs, snap); err != nil {
			return nil, fmt.Errorf("MRT record %d: %w", records, err)
		}
	}
	if records == 0 {
		return nil, fmt.Errorf("%w: empty MRT stream", ErrFormat)
	}

	return snap, nil
}

func consumeTableDumpV2Record(
	subType uint16,
	body []byte,
	targetCC string,
	targetASNs map[uint32]provenance.ProviderType,
	snap *Snapshot,
) error {
	switch subType {
	case mrtSubPeerIndexTable:
		return validatePeerIndexTable(body)
	case mrtSubRIBIPv4Unicast:
		return parseMRTRIBUnicast(body, true, targetCC, targetASNs, snap)
	case mrtSubRIBIPv6Unicast:
		return parseMRTRIBUnicast(body, false, targetCC, targetASNs, snap)
	default:
		return nil
	}
}

func validatePeerIndexTable(body []byte) error {
	// Collector BGP ID (4) + View Name Length (2) + View Name + Peer Count (2).
	if len(body) < minPeerIndexTableBytes {
		return fmt.Errorf("%w: truncated PEER_INDEX_TABLE", ErrFormat)
	}
	viewLen := int(binary.BigEndian.Uint16(body[4:6]))
	if 6+viewLen+2 > len(body) {
		return fmt.Errorf("%w: invalid PEER_INDEX_TABLE view length", ErrFormat)
	}

	return nil
}

func parseMRTRIBUnicast(
	body []byte,
	is4 bool,
	targetCC string,
	targetASNs map[uint32]provenance.ProviderType,
	snap *Snapshot,
) error {
	// Sequence (4) + PrefixLen (1) + Prefix (0..16) + EntryCount (2).
	if len(body) < minRIBHeaderBytes {
		return fmt.Errorf("%w: truncated RIB entry header", ErrFormat)
	}
	pBits := int(body[4])
	maxBits := 128
	if is4 {
		maxBits = 32
	}
	if pBits < 0 || pBits > maxBits {
		return fmt.Errorf("%w: invalid NLRI prefix length %d", ErrFormat, pBits)
	}
	octets := (pBits + byteRoundUp) / bitsPerByte
	if 5+octets+2 > len(body) {
		return fmt.Errorf("%w: truncated NLRI bytes", ErrFormat)
	}
	p, ok := decodeNLRIPrefix(body[5:5+octets], pBits, is4)
	if !ok {
		return fmt.Errorf("%w: invalid NLRI prefix", ErrFormat)
	}
	entryCount := int(binary.BigEndian.Uint16(body[5+octets : 7+octets]))
	rest := body[7+octets:]
	return extractRIBOrigins(rest, entryCount, p, targetCC, targetASNs, snap)
}

func decodeNLRIPrefix(packed []byte, pBits int, is4 bool) (netip.Prefix, bool) {
	if is4 {
		var b [4]byte
		copy(b[:], packed)
		p := netip.PrefixFrom(netip.AddrFrom4(b), pBits)

		return p.Masked(), p.IsValid()
	}
	var b [16]byte
	copy(b[:], packed)
	addr := netip.AddrFrom16(b)
	if addr.Is4In6() {
		return netip.Prefix{}, false
	}
	p := netip.PrefixFrom(addr, pBits)

	return p.Masked(), p.IsValid()
}

func extractRIBOrigins(
	rest []byte,
	entryCount int,
	prefix netip.Prefix,
	targetCC string,
	targetASNs map[uint32]provenance.ProviderType,
	snap *Snapshot,
) error {
	emitted := make(map[uint32]bool)
	offset := 0
	for range entryCount {
		if offset+ribEntryFixedHdrLen > len(rest) {
			return fmt.Errorf("%w: truncated RIB path entry", ErrFormat)
		}
		attrLen := int(binary.BigEndian.Uint16(rest[offset+6 : offset+8]))
		offset += ribEntryFixedHdrLen
		if offset+attrLen > len(rest) {
			return fmt.Errorf("%w: truncated BGP attributes in RIB entry", ErrFormat)
		}
		originASN, err := extractOriginASN4(rest[offset : offset+attrLen])
		if err != nil {
			return err
		}
		offset += attrLen
		if prefix.Bits() == 0 || originASN == 0 || emitted[originASN] {
			continue
		}
		emitted[originASN] = true
		snap.DFZRoutes = append(snap.DFZRoutes, provenance.DFZRoute{Prefix: prefix, OriginASN: originASN})
		if pt, match := targetASNs[originASN]; match && targetCC != "" {
			snap.Observations = append(snap.Observations, provenance.Observation{
				Prefix:    prefix,
				Source:    provenance.SourceBGPRPKI,
				Country:   targetCC,
				Policy:    provenance.Policy201,
				Provider:  pt,
				OriginASN: originASN,
			})
		}
	}
	if offset != len(rest) {
		return fmt.Errorf("%w: trailing RIB entry data", ErrFormat)
	}

	return nil
}

// Validate the complete attribute list before accepting even a well-formed AS_PATH.
func extractOriginASN4(attrs []byte) (uint32, error) {
	var path []byte
	for len(attrs) > 0 {
		if len(attrs) < bgpAttrHeaderLen {
			return 0, fmt.Errorf("%w: truncated BGP attribute header", ErrFormat)
		}
		flags, code := attrs[0], attrs[1]
		header, length := bgpAttrHeaderLen, int(attrs[2])
		if flags&bgpAttrExtLenBit != 0 {
			header++
			if len(attrs) < header {
				return 0, fmt.Errorf("%w: truncated BGP extended length", ErrFormat)
			}
			length = int(binary.BigEndian.Uint16(attrs[2:header]))
		}
		if header+length > len(attrs) {
			return 0, fmt.Errorf("%w: truncated BGP attribute value", ErrFormat)
		}
		if code == bgpAttrTypeASPath {
			if path != nil || flags&^bgpAttrExtLenBit != bgpAttrTransitiveBit {
				return 0, fmt.Errorf("%w: duplicate AS_PATH or invalid flags", ErrFormat)
			}
			path = attrs[header : header+length]
		}
		attrs = attrs[header+length:]
	}

	return parseASPath4Origin(path)
}

// Only a final AS_SEQUENCE on a set-free path supplies an explicit origin.
func parseASPath4Origin(path []byte) (uint32, error) {
	var origin uint32
	eligible := true
	hasSet := false
	for len(path) > 0 {
		if len(path) < asPathSegHeaderLen {
			return 0, fmt.Errorf("%w: truncated AS_PATH segment header", ErrFormat)
		}
		kind, count := path[0], int(path[1])
		path = path[asPathSegHeaderLen:]
		if kind < asPathSegSet || kind > asPathSegConfedSet || count == 0 || count*fourByteASNLen > len(path) {
			return 0, fmt.Errorf("%w: invalid AS_PATH segment", ErrFormat)
		}
		for range count {
			origin = binary.BigEndian.Uint32(path[:fourByteASNLen])
			path = path[fourByteASNLen:]
			if !provenance.ValidDFZASN(origin) {
				eligible = false
			}
		}
		if kind == asPathSegSet || kind == asPathSegConfedSet {
			hasSet = true
		}
		if kind != asPathSegSequence {
			origin = 0
		}
	}
	if hasSet || !eligible {
		return 0, nil
	}

	return origin, nil
}

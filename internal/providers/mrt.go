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
	for _, rawSrc := range sources {
		src := strings.TrimSpace(rawSrc)
		if src == "" {
			continue
		}
		spec := RequestSpec{URLOrPath: src, CacheKey: "mrt", CacheTTL: ttl}
		sub, parseErr := fetchParsed(ctx, fetcher, spec, openMRTDecompressed, func(r io.Reader) (*Snapshot, error) {
			rib, err := parseMRT(r, cfg.TargetCountry, cfg.TargetASNs, fetcher.Passes)
			if err != nil {
				return nil, err
			}
			if len(rib.DFZRoutes)+rib.routes == 0 {
				return nil, fmt.Errorf("%w: MRT contains no usable routes", ErrFormat)
			}

			return rib, nil
		})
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

	var sources []string
	spec := RequestSpec{URLOrPath: u.String()}
	spec.Validate = func(r *io.SectionReader) error {
		var parseErr error
		sources, parseErr = decodeBGPKITResponse(r, cleanCollectors)

		return parseErr
	}
	_, cleanup, err := fetcher.Open(ctx, spec)
	if err != nil {
		return nil, err
	}
	if err = cleanup(); err != nil {
		return nil, fmt.Errorf("release broker response: %w", err)
	}

	return sources, nil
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

func openMRTDecompressed(f *io.SectionReader) (io.Reader, func(), error) {
	br := bufio.NewReaderSize(f, 64*1024)
	magic, peekErr := br.Peek(2)
	if peekErr == nil && len(magic) == 2 {
		if magic[0] == gzipMagic0 && magic[1] == gzipMagic1 {
			gz, gzErr := gzip.NewReader(br)
			if gzErr != nil {
				return nil, nil, fmt.Errorf("%w: mrt gzip header: %w", ErrFormat, gzErr)
			}

			return &boundedReadVerifier{r: gz, limit: maxMRTDecompressedBytes}, func() { closeQuietly(gz) }, nil
		}
		if magic[0] == bzip2Magic0 && magic[1] == bzip2Magic1 {
			bz := bzip2.NewReader(br)

			return &boundedReadVerifier{r: bz, limit: maxMRTDecompressedBytes}, func() {}, nil
		}
	}

	return &boundedReadVerifier{r: br, limit: maxMRTDecompressedBytes}, func() {}, nil
}

// ParseMRTTableDumpV2 streams an RFC 6396 TABLE_DUMP_V2 RIB dump, collecting all
// DFZ routes and emitting SourceBGPRPKI observations for prefixes
// originated by targetASNs.
func ParseMRTTableDumpV2(
	r io.Reader,
	targetCountry string,
	targetASNs map[uint32]provenance.ProviderType,
) (*Snapshot, error) {
	return parseMRT(r, targetCountry, targetASNs, nil)
}

func parseMRT(
	r io.Reader,
	targetCountry string,
	targetASNs map[uint32]provenance.ProviderType,
	passes *Passes,
) (*Snapshot, error) {
	snap := NewStreamSnapshot(passes)
	cc := strings.ToUpper(strings.TrimSpace(targetCountry))
	var (
		hdr       [mrtHeaderLen]byte
		peerCount uint16
	)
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
		if _, err = io.ReadFull(r, body); err != nil {
			return nil, fmt.Errorf("%w: truncated MRT body at record %d: %w", ErrFormat, records, err)
		}
		records++
		if recType != mrtTypeTableDumpV2 {
			continue
		}
		switch subType {
		case mrtSubPeerIndexTable:
			peerCount, err = validatePeerIndexTable(body)
		case mrtSubRIBIPv4Unicast, mrtSubRIBIPv6Unicast:
			err = parseMRTRIBUnicast(body, subType == mrtSubRIBIPv4Unicast, peerCount, cc, targetASNs, snap)
		}
		if err != nil {
			return nil, fmt.Errorf("MRT record %d: %w", records, err)
		}
	}
	if records == 0 {
		return nil, fmt.Errorf("%w: empty MRT stream", ErrFormat)
	}

	return snap, nil
}

func validatePeerIndexTable(body []byte) (uint16, error) {
	// Collector BGP ID (4) + View Name Length (2) + View Name + Peer Count (2).
	if len(body) < minPeerIndexTableBytes {
		return 0, fmt.Errorf("%w: truncated PEER_INDEX_TABLE", ErrFormat)
	}
	viewLen := int(binary.BigEndian.Uint16(body[4:6]))
	if minPeerIndexTableBytes+viewLen > len(body) {
		return 0, fmt.Errorf("%w: invalid PEER_INDEX_TABLE view length", ErrFormat)
	}

	const (
		ipv6Peer  = 1
		as4Peer   = 2
		ipv6Extra = 16 - 4
		as4Extra  = 4 - 2
		minEntry  = 1 + 4 + 4 + 2 // Type, BGP ID, IPv4 address, 16-bit ASN.
	)
	offset := minPeerIndexTableBytes + viewLen
	count := binary.BigEndian.Uint16(body[offset-2 : offset])
	for range count {
		if len(body)-offset < minEntry || body[offset]&^byte(ipv6Peer|as4Peer) != 0 {
			return 0, fmt.Errorf("%w: invalid PEER_INDEX_TABLE peer", ErrFormat)
		}
		kind := body[offset]
		offset += minEntry
		if kind&ipv6Peer != 0 {
			offset += ipv6Extra
		}
		if kind&as4Peer != 0 {
			offset += as4Extra
		}
	}
	if offset != len(body) {
		return 0, fmt.Errorf("%w: PEER_INDEX_TABLE length mismatch", ErrFormat)
	}

	return count, nil
}

func parseMRTRIBUnicast(
	body []byte,
	is4 bool,
	peerCount uint16,
	targetCC string,
	targetASNs map[uint32]provenance.ProviderType,
	snap *Snapshot,
) error {
	if peerCount == 0 {
		return fmt.Errorf("%w: RIB requires a nonempty PEER_INDEX_TABLE", ErrFormat)
	}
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

	return extractRIBOrigins(rest, entryCount, peerCount, p, targetCC, targetASNs, snap)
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
	peerCount uint16,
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
		if binary.BigEndian.Uint16(rest[offset:]) >= peerCount {
			return fmt.Errorf("%w: RIB peer index out of bounds", ErrFormat)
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
		if err = emitOrigin(snap, prefix, originASN, targetCC, targetASNs); err != nil {
			return err
		}
	}
	if offset != len(rest) {
		return fmt.Errorf("%w: trailing RIB entry data", ErrFormat)
	}

	return nil
}

func emitOrigin(
	snap *Snapshot,
	prefix netip.Prefix,
	asn uint32,
	cc string,
	targets map[uint32]provenance.ProviderType,
) error {
	if err := snap.Route(provenance.DFZRoute{Prefix: prefix, OriginASN: asn}); err != nil {
		return err
	}
	pt, match := targets[asn]
	if !match || cc == "" {
		return nil
	}

	return snap.Observe(provenance.Observation{
		Prefix:    prefix,
		Source:    provenance.SourceBGPRPKI,
		Country:   cc,
		Policy:    provenance.Policy201,
		Provider:  pt,
		OriginASN: asn,
	})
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

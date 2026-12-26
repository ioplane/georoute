package provenance

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

const (
	maxVRPJSONBytes = 128 << 20
	asnDecimalBase  = 10
	asnBitWidth     = 32
)

// RPKIState represents the RFC 6811 Route Origin Validation outcome.
type RPKIState uint8

// RFC 6811 Section 2 validation outcomes.
const (
	RPKINotFound RPKIState = iota
	RPKIValid
	RPKIInvalid
)

// ErrInvalidVRP indicates a malformed RPKI Validated ROA Payload set.
var ErrInvalidVRP = errors.New("invalid RPKI VRP payload")

// VRP represents a single Validated ROA Payload entry from Routinator or rpki-client.
type VRP struct {
	Prefix    netip.Prefix
	ASN       uint32
	MaxLength uint8
}

// VRPTable indexes VRPs by address family and prefix length for fast RFC 6811 lookup.
type VRPTable struct {
	v4ByLen [ipv4BitLen + 1]map[netip.Prefix][]VRP
	v6ByLen [ipv6BitLen + 1]map[netip.Prefix][]VRP
	as0     []netip.Prefix
	count   int
}

// NewVRPTable builds an indexed RFC 6811 lookup table from validated ROAs.
func NewVRPTable(vrps []VRP) (*VRPTable, error) {
	t := &VRPTable{}
	for _, item := range vrps {
		if err := t.insert(item); err != nil {
			return nil, err
		}
	}

	return t, nil
}

func (t *VRPTable) insert(item VRP) error {
	if !item.Prefix.IsValid() || item.Prefix != item.Prefix.Masked() || item.Prefix.Addr().Is4In6() {
		return fmt.Errorf("%w: noncanonical prefix %v", ErrInvalidVRP, item.Prefix)
	}
	maxFamilyBits := ipv6BitLen
	if item.Prefix.Addr().Is4() {
		maxFamilyBits = ipv4BitLen
	}
	pBits := item.Prefix.Bits()
	if pBits == 0 || int(item.MaxLength) < pBits || int(item.MaxLength) > maxFamilyBits {
		return fmt.Errorf("%w: invalid maxLength %d for %s", ErrInvalidVRP, item.MaxLength, item.Prefix)
	}
	if item.ASN == 0 {
		t.as0 = append(t.as0, item.Prefix)
	}
	if item.Prefix.Addr().Is4() {
		if t.v4ByLen[pBits] == nil {
			t.v4ByLen[pBits] = make(map[netip.Prefix][]VRP)
		}
		t.v4ByLen[pBits][item.Prefix] = append(t.v4ByLen[pBits][item.Prefix], item)
	} else {
		if t.v6ByLen[pBits] == nil {
			t.v6ByLen[pBits] = make(map[netip.Prefix][]VRP)
		}
		t.v6ByLen[pBits][item.Prefix] = append(t.v6ByLen[pBits][item.Prefix], item)
	}
	t.count++

	return nil
}

// Len returns the total number of indexed VRP entries.
func (t *VRPTable) Len() int {
	if t == nil {
		return 0
	}

	return t.count
}

// AS0Disavowed returns all prefixes covered by RFC 7607 AS0 ROAs (never routable).
func (t *VRPTable) AS0Disavowed() []netip.Prefix {
	if t == nil || len(t.as0) == 0 {
		return nil
	}
	out := make([]netip.Prefix, len(t.as0))
	copy(out, t.as0)

	return out
}

// Validate evaluates RFC 6811 Section 2 Route Origin Validation for (prefix, originASN).
func (t *VRPTable) Validate(prefix netip.Prefix, originASN uint32) RPKIState {
	if t == nil || t.count == 0 || !prefix.IsValid() {
		return RPKINotFound
	}
	p := prefix.Masked()
	pBits := p.Bits()
	covered := false

	for maskLen := pBits; maskLen >= 1; maskLen-- {
		var bucket map[netip.Prefix][]VRP
		if p.Addr().Is4() {
			bucket = t.v4ByLen[maskLen]
		} else {
			bucket = t.v6ByLen[maskLen]
		}
		if len(bucket) == 0 {
			continue
		}
		ancestor := netip.PrefixFrom(p.Addr(), maskLen).Masked()
		candidates := bucket[ancestor]
		for _, vrp := range candidates {
			covered = true
			if vrp.ASN != 0 && originASN != 0 && vrp.ASN == originASN && pBits <= int(vrp.MaxLength) {
				return RPKIValid
			}
		}
	}

	if covered {
		return RPKIInvalid
	}

	return RPKINotFound
}

// ParseVRPJSON parses a Routinator or rpki-client JSON VRP export.
func ParseVRPJSON(r io.Reader) (*VRPTable, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxVRPJSONBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read: %w", ErrInvalidVRP, err)
	}
	if len(raw) > maxVRPJSONBytes {
		return nil, fmt.Errorf("%w: exceeds %d bytes", ErrInvalidVRP, maxVRPJSONBytes)
	}

	//nolint:tagliatelle // Standard Routinator/rpki-client VRP JSON schema uses maxLength.
	var doc struct {
		ROAs []struct {
			ASN       any    `json:"asn"`
			Prefix    string `json:"prefix"`
			TA        string `json:"ta"`
			MaxLength int    `json:"maxLength"`
		} `json:"roas"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%w: decode JSON: %w", ErrInvalidVRP, err)
	}
	if len(doc.ROAs) == 0 {
		return nil, fmt.Errorf("%w: empty roas array", ErrInvalidVRP)
	}

	vrps := make([]VRP, 0, len(doc.ROAs))
	for _, entry := range doc.ROAs {
		asn, asnErr := parseVRPASN(entry.ASN)
		if asnErr != nil {
			return nil, asnErr
		}
		p, pErr := netip.ParsePrefix(strings.TrimSpace(entry.Prefix))
		if pErr != nil || p != p.Masked() || p.Addr().Is4In6() {
			return nil, fmt.Errorf("%w: invalid prefix %q", ErrInvalidVRP, entry.Prefix)
		}
		maxLen := entry.MaxLength
		if maxLen == 0 {
			maxLen = p.Bits()
		}
		if maxLen < 0 || maxLen > ipv6BitLen {
			return nil, fmt.Errorf("%w: out-of-range maxLength %d", ErrInvalidVRP, maxLen)
		}
		vrps = append(vrps, VRP{Prefix: p, ASN: asn, MaxLength: uint8(maxLen)})
	}

	return NewVRPTable(vrps)
}

func parseVRPASN(raw any) (uint32, error) {
	switch v := raw.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		trimmed = strings.TrimPrefix(trimmed, "AS")
		trimmed = strings.TrimPrefix(trimmed, "as")
		n, err := strconv.ParseUint(trimmed, asnDecimalBase, asnBitWidth)
		if err != nil {
			return 0, fmt.Errorf("%w: invalid ASN %q", ErrInvalidVRP, v)
		}

		return uint32(n), nil
	case float64:
		if v < 0 || v > float64(^uint32(0)) || v != float64(uint64(v)) {
			return 0, fmt.Errorf("%w: invalid numeric ASN %v", ErrInvalidVRP, v)
		}

		return uint32(v), nil
	default:
		return 0, fmt.Errorf("%w: unsupported ASN type %T", ErrInvalidVRP, raw)
	}
}

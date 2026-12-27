package provenance

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

const (
	maxVRPJSONBytes  = 128 << 20
	maxVRPFieldBytes = 64 << 10
	asnDecimalBase   = 10
	asnBitWidth      = 32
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
	v4ByLen [ipv4BitLen + 1]map[netip.Prefix]map[uint32]uint8
	v6ByLen [ipv6BitLen + 1]map[netip.Prefix]map[uint32]uint8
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

func validateVRP(item VRP) error {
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

	return nil
}

func (t *VRPTable) insert(item VRP) error {
	before := t.count
	if err := t.Add(item); err != nil {
		return err
	}
	// The public parsers count input records, including duplicate authorizations.
	t.count = before + 1

	return nil
}

// Add indexes one distinct prefix and origin, keeping the longest authorization.
func (t *VRPTable) Add(item VRP) error {
	if err := validateVRP(item); err != nil {
		return err
	}
	bits := item.Prefix.Bits()
	buckets := t.v6ByLen[:]
	if item.Prefix.Addr().Is4() {
		buckets = t.v4ByLen[:]
	}
	if buckets[bits] == nil {
		buckets[bits] = make(map[netip.Prefix]map[uint32]uint8)
	}
	origins := buckets[bits][item.Prefix]
	if origins == nil {
		origins = make(map[uint32]uint8)
		buckets[bits][item.Prefix] = origins
	}
	if origins[item.ASN] == 0 {
		t.count++
		if item.ASN == 0 {
			t.as0 = append(t.as0, item.Prefix)
		}
	}
	origins[item.ASN] = max(origins[item.ASN], item.MaxLength)

	return nil
}

// RetainCovering keeps the ancestors needed by the next sorted shard.
func (t *VRPTable) RetainCovering(next netip.Addr) {
	t.count = 0
	t.as0 = t.as0[:0]
	t.retainFamily(t.v4ByLen[:], next)
	t.retainFamily(t.v6ByLen[:], next)
}

func (t *VRPTable) retainFamily(family []map[netip.Prefix]map[uint32]uint8, next netip.Addr) {
	for _, bucket := range family {
		for p, origins := range bucket {
			if !p.Contains(next) {
				delete(bucket, p)

				continue
			}
			t.count += len(origins)
			if origins[0] != 0 {
				t.as0 = append(t.as0, p)
			}
		}
	}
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
		var bucket map[netip.Prefix]map[uint32]uint8
		if p.Addr().Is4() {
			bucket = t.v4ByLen[maskLen]
		} else {
			bucket = t.v6ByLen[maskLen]
		}
		if len(bucket) == 0 {
			continue
		}
		ancestor := netip.PrefixFrom(p.Addr(), maskLen).Masked()
		origins := bucket[ancestor]
		if origins != nil {
			covered = true
			if originASN != 0 && pBits <= int(origins[originASN]) {
				return RPKIValid
			}
		}
	}

	if covered {
		return RPKIInvalid
	}

	return RPKINotFound
}

// ParseVRPJSON indexes a validated Routinator or rpki-client export.
func ParseVRPJSON(r io.Reader) (*VRPTable, error) {
	table := &VRPTable{}
	if err := StreamVRPJSON(r, table.insert); err != nil {
		return nil, err
	}

	return table, nil
}

// StreamVRPJSON validates every entry. Discard staged rows if the stream fails.
func StreamVRPJSON(r io.Reader, visit func(VRP) error) error {
	return decodeVRPJSON(&io.LimitedReader{R: r, N: maxVRPJSONBytes + 1}, visit)
}

// Limit decoder read-ahead before materializing each token, VRP or metadata object.
// Bytes already buffered by jsontext count against the same budget.
type vrpDecoder struct {
	*jsontext.Decoder

	window   *io.LimitedReader
	inRecord bool
}

func (d *vrpDecoder) resetWindow() {
	if !d.inRecord {
		d.window.N = maxVRPFieldBytes - int64(len(d.UnreadBuffer()))
	}
}

func (d *vrpDecoder) peek() jsontext.Kind {
	d.resetWindow()

	return d.PeekKind()
}

func (d *vrpDecoder) token() (jsontext.Token, error) {
	d.resetWindow()
	tok, err := d.ReadToken()
	if errors.Is(err, io.EOF) {
		return jsontext.Token{}, io.EOF
	}
	if err != nil {
		return jsontext.Token{}, fmt.Errorf("decode token: %w", err)
	}

	return tok, nil
}

func decodeVRPJSON(input *io.LimitedReader, visit func(VRP) error) error {
	window := &io.LimitedReader{R: input, N: maxVRPFieldBytes}
	dec := &vrpDecoder{Decoder: jsontext.NewDecoder(window), window: window}
	if err := readVRPDocument(dec, visit); err != nil {
		return fmt.Errorf("%w: decode JSON: %w", ErrInvalidVRP, err)
	}
	_, err := dec.token()
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: read end of export: %w", ErrInvalidVRP, err)
	}
	if err == nil || input.N == 0 || window.N == 0 {
		return fmt.Errorf("%w: trailing data or size limit exceeded", ErrInvalidVRP)
	}

	return nil
}

func expectKind(dec *vrpDecoder, want jsontext.Kind) error {
	tok, err := dec.token()
	if err != nil {
		return fmt.Errorf("read token: %w", err)
	}
	if tok.Kind() != want {
		return fmt.Errorf("%w: expected %q", ErrInvalidVRP, want)
	}

	return nil
}

func readVRPDocument(dec *vrpDecoder, visit func(VRP) error) error {
	if err := expectKind(dec, '{'); err != nil {
		return err
	}
	found := false
	for dec.peek() == '"' {
		key, err := dec.token()
		if err != nil {
			return fmt.Errorf("read member: %w", err)
		}
		switch key.String() {
		case "roas":
			if err = readROAs(dec, visit); err != nil {
				return err
			}
			found = true
		case "metadata":
			if dec.peek() != '{' {
				return ErrInvalidVRP
			}
			dec.resetWindow()
			if err = dec.SkipValue(); err != nil {
				return fmt.Errorf("read metadata: %w", err)
			}
		case "aspas", "bgpsec_keys", "nonfunc_cas", "spls":
			if err = skipVRPArray(dec); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: unknown export member", ErrInvalidVRP)
		}
	}
	if !found {
		return fmt.Errorf("%w: missing roas", ErrInvalidVRP)
	}

	return expectKind(dec, '}')
}

func skipVRPArray(dec *vrpDecoder) error {
	if err := expectKind(dec, '['); err != nil {
		return err
	}
	for dec.peek() != ']' {
		// Limit each entry, including nested names, independently of the array size.
		buffered := bytes.TrimLeft(dec.UnreadBuffer(), ", \t\r\n")
		dec.window.N = maxVRPFieldBytes - int64(len(buffered))
		if err := dec.SkipValue(); err != nil {
			return fmt.Errorf("skip export entry: %w", err)
		}
	}

	return expectKind(dec, ']')
}

func readROAs(dec *vrpDecoder, visit func(VRP) error) error {
	if err := expectKind(dec, '['); err != nil {
		return err
	}
	if dec.peek() != '{' {
		return fmt.Errorf("%w: expected nonempty roas array", ErrInvalidVRP)
	}
	for dec.peek() == '{' {
		item, err := readVRP(dec)
		if err != nil {
			return err
		}
		if err = visit(item); err != nil {
			return fmt.Errorf("stage VRP: %w", err)
		}
	}

	return expectKind(dec, ']')
}

func readVRP(dec *vrpDecoder) (VRP, error) {
	if err := expectKind(dec, '{'); err != nil {
		return VRP{}, err
	}
	// Count the opening brace and share the remaining window across all fields.
	dec.window.N = maxVRPFieldBytes - 1 - int64(len(dec.UnreadBuffer()))
	dec.inRecord = true
	defer func() { dec.inRecord = false }()

	var item VRP
	var hasASN, hasMax bool
	for dec.peek() == '"' {
		key, err := dec.token()
		if err != nil {
			return VRP{}, fmt.Errorf("read VRP field: %w", err)
		}
		name := key.String()
		value, err := dec.token()
		if err != nil {
			return VRP{}, fmt.Errorf("read VRP value: %w", err)
		}
		if err = item.setField(name, value); err != nil {
			return VRP{}, err
		}
		hasASN = hasASN || name == "asn"
		hasMax = hasMax || name == "maxLength"
	}
	if err := expectKind(dec, '}'); err != nil {
		return VRP{}, err
	}
	if !hasASN || !item.Prefix.IsValid() {
		return VRP{}, fmt.Errorf("%w: missing ASN or prefix", ErrInvalidVRP)
	}
	if !hasMax {
		bits := item.Prefix.Bits()
		if bits < 0 || bits > ipv6BitLen {
			return VRP{}, ErrInvalidVRP
		}
		item.MaxLength = uint8(bits)
	}

	return item, validateVRP(item)
}

func (v *VRP) setField(name string, tok jsontext.Token) error {
	switch name {
	case "asn":
		return v.setASN(tok)
	case "prefix":
		p, err := netip.ParsePrefix(tok.String())
		if err != nil {
			return fmt.Errorf("parse VRP prefix: %w", err)
		}
		v.Prefix = p
	case "maxLength", "expires":
		if tok.Kind() != '0' {
			return ErrInvalidVRP
		}
		n, err := strconv.ParseUint(tok.String(), asnDecimalBase, 64)
		if err != nil {
			return fmt.Errorf("parse VRP integer: %w", err)
		}
		if name == "maxLength" {
			if n > ipv6BitLen {
				return ErrInvalidVRP
			}
			v.MaxLength = uint8(n)
		}
	case "ta":
		if tok.Kind() != '"' {
			return ErrInvalidVRP
		}
	default:
		return fmt.Errorf("%w: unknown VRP field", ErrInvalidVRP)
	}

	return nil
}

func (v *VRP) setASN(tok jsontext.Token) error {
	raw := tok.String()
	if tok.Kind() == '"' && (strings.HasPrefix(raw, "AS") || strings.HasPrefix(raw, "as")) {
		raw = raw[len("AS"):]
	}
	n, err := strconv.ParseUint(raw, asnDecimalBase, asnBitWidth)
	if err != nil {
		return fmt.Errorf("parse ASN: %w", err)
	}
	v.ASN = uint32(n)

	return nil
}

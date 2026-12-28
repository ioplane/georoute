// Package manifest authenticates GoBGP feeds and ocserv profiles.
package manifest

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"unicode/utf8"
)

// Domain identifies the configured payload format and HKDF info.
type Domain string

// Manifest domains separate keys even for identical payload bytes.
const (
	DomainGoBGPV1       Domain = "georoute-gobgp-manifest-v1"
	DomainGoBGPV2JSON   Domain = "georoute-gobgp-manifest-v2-json"
	DomainGoBGPV2NDJSON Domain = "georoute-gobgp-manifest-v2-ndjson"
	DomainOcservV1      Domain = "georoute-ocserv-manifest-v1"
)

const (
	hexDigitsPerByte  = 2
	manifestSaltBytes = 16
	safeJSONIntBits   = 53
	decimalBase       = 10
	int64BitSize      = 64
	maxSafeJSONInt    = int64(1)<<safeJSONIntBits - 1
	minSafeJSONInt    = -maxSafeJSONInt
)

var (
	// ErrInvalid reports an invalid envelope, mismatched feed or unstable manifest.
	ErrInvalid = errors.New("invalid manifest")
	errKey     = errors.New("expected a 32-byte manifest key in hex")
	errNumber  = errors.New("expected a safe JSON integer")
)

// Key owns the decoded master secret.
type Key struct{ *keyMaterial }

type keyMaterial struct{ secret []byte }

func (Key) String() string { return "[redacted]" }

// GoString redacts debug output.
func (Key) GoString() string { return "[redacted]" }

// Zero erases the key buffer and disables this key.
func (k Key) Zero() {
	if km := k.keyMaterial; km != nil {
		clear(km.secret)
		km.secret = nil
	}
}

// ParseKey accepts exactly 64 hexadecimal digits.
func ParseKey(raw []byte) (*Key, error) {
	if len(raw) != hexDigitsPerByte*sha256.Size {
		return nil, errKey
	}
	k := &Key{&keyMaterial{secret: make([]byte, sha256.Size)}}
	_, err := hex.Decode(k.secret, raw)
	if err != nil {
		k.Zero()

		return nil, errKey
	}

	return k, nil
}

// Canonical returns RFC 8785 bytes for JSON with safe integer numbers only.
func Canonical(raw []byte) ([]byte, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	for dec.PeekKind() != 0 {
		tok, err := dec.ReadToken()
		if err != nil {
			return nil, fmt.Errorf("read JSON: %w", err)
		}
		if tok.Kind() == '0' {
			n, parseErr := strconv.ParseInt(tok.String(), decimalBase, int64BitSize)
			if parseErr != nil || n < minSafeJSONInt || n > maxSafeJSONInt {
				return nil, errNumber
			}
		}
	}
	v := jsontext.Value(bytes.Clone(raw))
	err := v.Canonicalize()
	if err != nil {
		return nil, fmt.Errorf("canonical JSON: %w", err)
	}

	return v, nil
}

// Valid reports whether the domain has a defined payload contract.
func (d Domain) Valid() bool {
	switch d {
	case DomainGoBGPV1, DomainGoBGPV2JSON, DomainGoBGPV2NDJSON, DomainOcservV1:
		return true
	default:
		return false
	}
}

func (d Domain) payload(raw []byte) ([]byte, error) {
	switch d {
	case DomainGoBGPV1, DomainGoBGPV2JSON:
		data, err := Canonical(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		if !isJSONObject(data) {
			return nil, ErrInvalid
		}

		return data, nil
	case DomainGoBGPV2NDJSON, DomainOcservV1:
		if !d.validLines(raw) {
			return nil, ErrInvalid
		}

		return raw, nil
	default:
		return nil, ErrInvalid
	}
}

func isJSONObject(data []byte) bool {
	return len(data) > 0 && data[0] == '{' && data[len(data)-1] == '}'
}

var ocservHeader = regexp.MustCompile(`^# georoute target=ocserv schema=1 country=[A-Z]{2} ` +
	`group=[a-z0-9][a-z0-9._-]{0,63} expansion=0$`)

func (d Domain) validLines(raw []byte) bool {
	if len(raw) == 0 || raw[len(raw)-1] != '\n' || bytes.ContainsRune(raw, '\r') ||
		bytes.HasPrefix(raw, []byte("\ufeff")) || !utf8.Valid(raw) {
		return false
	}
	body := raw[:len(raw)-1]
	if d == DomainGoBGPV2NDJSON {
		return validNDJSON(body)
	}

	return validOcserv(body)
}

func validOcserv(body []byte) bool {
	header, routes, found := bytes.Cut(body, []byte{'\n'})
	if !found || !ocservHeader.Match(header) || !bytes.HasPrefix(routes, []byte("route = ")) {
		return false
	}
	var noRoute bool
	var prev netip.Prefix
	var pending []netip.Prefix
	for line := range bytes.SplitSeq(routes, []byte{'\n'}) {
		name, value, ok := bytes.Cut(line, []byte(" = "))
		if !ok {
			return false
		}
		switch string(name) {
		case "route":
			if noRoute {
				return false
			}
		case "no-route":
			if !noRoute {
				noRoute = true
				prev = netip.Prefix{}
			}
		default:
			return false
		}
		raw := string(value)
		p, err := netip.ParsePrefix(raw)
		if err != nil || !validOcservPrefix(raw, prev, p, noRoute) {
			return false
		}
		prev = p
		if !noRoute {
			pending = append(pending, p)
			continue
		}
		pending, ok = advanceOcservRoutes(pending, p)
		if !ok {
			return false
		}
	}

	return true
}

// Both groups are sorted, so discard earlier routes only after ruling out overlap.
func advanceOcservRoutes(routes []netip.Prefix, excluded netip.Prefix) ([]netip.Prefix, bool) {
	for len(routes) > 0 {
		if routes[0].Overlaps(excluded) {
			return nil, false
		}
		if excluded.Addr().Less(routes[0].Addr()) {
			break
		}
		routes = routes[1:]
	}

	return routes, true
}

func validOcservPrefix(raw string, prev, p netip.Prefix, noRoute bool) bool {
	if raw != p.String() || p.Bits() <= 0 || p.Addr().Is4In6() || p != p.Masked() {
		return false
	}
	if !prev.IsValid() {
		return true
	}
	if !prev.Addr().Less(p.Addr()) || prev.Overlaps(p) {
		return false
	}

	return noRoute || prev.Bits() != p.Bits() ||
		!netip.PrefixFrom(prev.Addr(), prev.Bits()-1).Masked().Contains(p.Addr())
}

func validNDJSON(body []byte) bool {
	header, rest, found := bytes.Cut(body, []byte{'\n'})
	if !found || !validRecord(header, `"header"`) {
		return false
	}
	const maxPolicies = 3
	for count := 0; ; count++ {
		line, tail, more := bytes.Cut(rest, []byte{'\n'})
		if !more {
			return count > 0 && validRecord(line, `"trailer"`)
		}
		if count == maxPolicies || !validRecord(line, `"policy"`) {
			return false
		}
		rest = tail
	}
}

func validRecord(line []byte, want string) bool {
	if !isJSONObject(line) {
		return false
	}
	canonical, err := Canonical(line)
	if err != nil || !bytes.Equal(line, canonical) {
		return false
	}
	var fields map[string]json.RawMessage

	return json.Unmarshal(line, &fields) == nil && string(fields["record"]) == want
}

//nolint:tagliatelle // External manifest v1 wire schema uses hmacSha256.
type envelope struct {
	Digest string `json:"sha256"`
	Salt   string `json:"salt"`
	MAC    string `json:"hmacSha256"`
}

func (e envelope) encode() ([]byte, error) {
	raw, err := json.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("encode manifest: %w", err)
	}

	return Canonical(raw)
}

// Sign authenticates the SHA-256 digest with a fresh salt.
func (k Key) Sign(feed []byte) ([]byte, error) {
	return k.SignForDomain(DomainGoBGPV1, feed)
}

// SignForDomain authenticates the configured payload with a fresh salt.
func (k Key) SignForDomain(domain Domain, feed []byte) ([]byte, error) {
	payload, err := domain.payload(feed)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(payload)
	var salt [manifestSaltBytes]byte
	_, err = rand.Read(salt[:])
	if err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	tag, err := k.tag(digest, salt[:], domain)
	if err != nil {
		return nil, err
	}

	return envelope{
		Digest: hex.EncodeToString(digest[:]),
		Salt:   hex.EncodeToString(salt[:]),
		MAC:    hex.EncodeToString(tag),
	}.encode()
}

// VerifyPair authenticates a feed between two reads of the same manifest.
// Each read must return an independent snapshot.
func (k Key) VerifyPair(readManifest, readFeed func() ([]byte, error)) error {
	return k.VerifyPairForDomain(DomainGoBGPV1, readManifest, readFeed)
}

// VerifyPairForDomain requires a stable manifest across both reads.
func (k Key) VerifyPairForDomain(domain Domain, readManifest, readFeed func() ([]byte, error)) error {
	if !domain.Valid() {
		return ErrInvalid
	}
	first, err := readManifest()
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	feed, err := readFeed()
	if err != nil {
		return fmt.Errorf("read feed: %w", err)
	}
	if err = k.VerifyForDomain(domain, feed, first); err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	last, err := readManifest()
	if err != nil {
		return fmt.Errorf("reread manifest: %w", err)
	}
	if !bytes.Equal(first, last) {
		return fmt.Errorf("%w: manifest changed during verification", ErrInvalid)
	}

	return nil
}

// Verify authenticates the complete canonical payload and strict envelope.
func (k Key) Verify(feed, raw []byte) error {
	return k.VerifyForDomain(DomainGoBGPV1, feed, raw)
}

// VerifyForDomain checks the envelope against the expected domain and payload.
func (k Key) VerifyForDomain(domain Domain, feed, raw []byte) error {
	if !domain.Valid() {
		return ErrInvalid
	}
	canonical, err := Canonical(raw)
	if err != nil {
		return err
	}
	var e envelope
	err = json.Unmarshal(canonical, &e)
	if err != nil {
		return ErrInvalid
	}
	expected, err := e.encode()
	if err != nil {
		return err
	}
	if !bytes.Equal(expected, canonical) {
		return ErrInvalid
	}
	salt, err := hex.DecodeString(e.Salt)
	if err != nil || len(salt) != manifestSaltBytes || hex.EncodeToString(salt) != e.Salt {
		return ErrInvalid
	}
	payload, err := domain.payload(feed)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(payload)
	if hex.EncodeToString(digest[:]) != e.Digest {
		return ErrInvalid
	}
	tag, err := k.tag(digest, salt, domain)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(e.MAC), []byte(hex.EncodeToString(tag))) != 1 {
		return ErrInvalid
	}

	return nil
}

func (k Key) tag(digest [sha256.Size]byte, salt []byte, info Domain) ([]byte, error) {
	if k.keyMaterial == nil || len(k.secret) != sha256.Size {
		return nil, errKey
	}
	derived, err := hkdf.Key(sha256.New, k.secret, salt, string(info), sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("derive MAC key: %w", err)
	}
	defer clear(derived)
	mac := hmac.New(sha256.New, derived)
	_, _ = mac.Write(digest[:]) // fail-silent-ok: hash.Hash.Write never fails.

	return mac.Sum(nil), nil
}

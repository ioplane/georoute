// Package manifest authenticates canonical GoBGP feed JSON.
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
	"io"
	"strconv"
)

const (
	domain            = "georoute-gobgp-manifest-v1"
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
	for {
		tok, err := dec.ReadToken()
		if errors.Is(err, io.EOF) {
			break
		}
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
	payload, err := Canonical(feed)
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
	first, err := readManifest()
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	feed, err := readFeed()
	if err != nil {
		return fmt.Errorf("read feed: %w", err)
	}
	if err = k.Verify(feed, first); err != nil {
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
	payload, err := Canonical(feed)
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

func (k Key) tag(digest [sha256.Size]byte, salt []byte, info string) ([]byte, error) {
	if k.keyMaterial == nil || len(k.secret) != sha256.Size {
		return nil, errKey
	}
	derived, err := hkdf.Key(sha256.New, k.secret, salt, info, sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("derive MAC key: %w", err)
	}
	defer clear(derived)
	mac := hmac.New(sha256.New, derived)
	_, _ = mac.Write(digest[:]) // fail-silent-ok: hash.Hash.Write never fails.

	return mac.Sum(nil), nil
}

package auth

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	headerPrefix = "x-georoute-"
	idemHeader   = "idempotency-key"
	timeLayout   = "2006-01-02T15:04:05Z"
	saltBytes    = 16
	maxName      = 64
)

// ParsedHeaders retains exact signed strings and decoded signature material.
type ParsedHeaders struct {
	Timestamp      time.Time
	KeyID          string
	AuthScheme     AuthScheme
	Nonce          string
	IdempotencyKey string
	Salt           []byte
	Signature      []byte
}

func validName(s string) bool {
	if s == "" || len(s) > maxName {
		return false
	}
	for i, c := range s {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || i > 0 && (c == '-' || c == '_') {
			continue
		}

		return false
	}

	return true
}

func validPrincipal(id string) bool {
	return validName(id) && id != ReservedLocalActor
}

func validKeyID(id string) bool {
	return validName(id) && id != ReservedKeyID
}

func validUUID(id string) bool {
	value, err := uuid.Parse(id)

	return err == nil && value.String() == id
}

func lowerHex(s string, size int) bool {
	if len(s) != hex.EncodedLen(size) {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}

	return true
}

func invalidIdempotency(code ViolationCode) error {
	err := failure(ReasonIdempotencyKeyInvalid)
	err.Violations = []FieldViolation{{Field: idemHeader, Code: code, Message: "invalid idempotency header"}}

	return err
}

func collectHeaders(raw map[string][]string) (map[string]string, error) {
	fields := make(map[string]string)
	duplicate := false
	for name, values := range raw {
		key := strings.ToLower(name)
		if !strings.HasPrefix(key, headerPrefix) && key != idemHeader {
			continue
		}
		if _, exists := fields[key]; exists || len(values) != 1 {
			if key != idemHeader {
				return nil, failure(ReasonAuthenticationFailed)
			}
			duplicate = true

			continue
		}
		fields[key] = values[0]
	}
	if duplicate {
		return nil, invalidIdempotency(ViolationDuplicate)
	}

	return fields, nil
}

// ParseHeaders rejects duplicate, missing and noncanonical signed fields.
func ParseHeaders(raw map[string][]string, isMutation bool) (ParsedHeaders, error) {
	fields, err := collectHeaders(raw)
	if err != nil {
		return ParsedHeaders{}, err
	}

	id, present := fields[idemHeader]
	switch {
	case isMutation && !present:
		return ParsedHeaders{}, invalidIdempotency(ViolationRequired)
	case !isMutation && present:
		return ParsedHeaders{}, invalidIdempotency(ViolationForbidden)
	case present && !validUUID(id):
		return ParsedHeaders{}, invalidIdempotency(ViolationInvalidFormat)
	}

	stamp := fields[headerPrefix+"timestamp"]
	ts, err := time.Parse(timeLayout, stamp)
	h := ParsedHeaders{
		KeyID: fields[headerPrefix+"key-id"], AuthScheme: AuthScheme(fields[headerPrefix+"auth-scheme"]),
		Nonce: fields[headerPrefix+"nonce"], Timestamp: ts, IdempotencyKey: id,
	}
	if err != nil || ts.Format(timeLayout) != stamp || !validKeyID(h.KeyID) || !lowerHex(h.Nonce, saltBytes) {
		return ParsedHeaders{}, failure(ReasonAuthenticationFailed)
	}

	return parseSignature(h, fields)
}

func parseSignature(h ParsedHeaders, fields map[string]string) (ParsedHeaders, error) {
	salt, present := fields[headerPrefix+"salt"]
	size := ed25519.SignatureSize
	switch h.AuthScheme {
	case AuthSchemeEd25519:
		if present {
			return ParsedHeaders{}, failure(ReasonAuthenticationFailed)
		}
	case AuthSchemeHKDFHMACSHA256:
		if !lowerHex(salt, saltBytes) {
			return ParsedHeaders{}, failure(ReasonAuthenticationFailed)
		}
		size = sha256.Size
	default:
		return ParsedHeaders{}, failure(ReasonAuthenticationFailed)
	}
	signature := fields[headerPrefix+"signature"]
	if !lowerHex(signature, size) {
		return ParsedHeaders{}, failure(ReasonAuthenticationFailed)
	}
	saltBytesDecoded, saltErr := hex.DecodeString(salt)
	sig, err := hex.DecodeString(signature)
	if saltErr != nil || err != nil {
		return ParsedHeaders{}, failure(ReasonAuthenticationFailed)
	}
	h.Salt, h.Signature = saltBytesDecoded, sig

	return h, nil
}

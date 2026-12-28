package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"

	"github.com/ioplane/georoute/internal/manifest"
)

// BodyDigestHex hashes the original transport bytes.
func BodyDigestHex(body []byte) string {
	sum := sha256.Sum256(body)

	return hex.EncodeToString(sum[:])
}

// CanonicalRequest contains the signed fields including an empty read idempotency key.
type CanonicalRequest struct {
	Audience       string     `json:"audience"`
	AuthScheme     AuthScheme `json:"auth_scheme"`
	BodySHA256     string     `json:"body_sha256"`
	IdempotencyKey string     `json:"idempotency_key"`
	KeyID          string     `json:"key_id"`
	Nonce          string     `json:"nonce"`
	Operation      string     `json:"operation"`
	Principal      string     `json:"principal"`
	Timestamp      string     `json:"timestamp"`
	Version        string     `json:"version"`
}

// BuildCanonicalRequest encodes the versioned RFC 8785 envelope.
func BuildCanonicalRequest(req CanonicalRequest) ([]byte, error) {
	req.Version = RequestVersion
	raw, err := json.Marshal(req)
	if err != nil {
		return nil, failure(ReasonInvalidArgument)
	}
	data, err := manifest.Canonical(raw)
	if err != nil {
		return nil, failure(ReasonInvalidArgument)
	}

	return data, nil
}

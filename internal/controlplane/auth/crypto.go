package auth

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

// SecretKey owns one automation master key. Call Zero after the last use.
//
//nolint:recvcheck // Value receivers redact copies while Zero must mutate the owner.
type SecretKey struct {
	secret []byte
}

func (SecretKey) String() string { return "[redacted]" }

// GoString prevents diagnostic formatting from exposing key material.
func (SecretKey) GoString() string { return "[redacted]" }

// Zero clears the owned bytes before releasing them.
func (s *SecretKey) Zero() {
	clear(s.secret)
	s.secret = nil
}

// ParseSecretKeyHex decodes a master key with at most one trailing LF.
func ParseSecretKeyHex(raw []byte) (*SecretKey, error) {
	if len(raw) == MaxSecretFileBytes && raw[len(raw)-1] == '\n' {
		raw = raw[:len(raw)-1]
	}
	if len(raw) != hex.EncodedLen(sha256.Size) {
		return nil, failure(ReasonKeyMaterialUnavailable)
	}
	key := make([]byte, sha256.Size)
	if n, err := hex.Decode(key, raw); err != nil || n != len(key) {
		clear(key)

		return nil, failure(ReasonKeyMaterialUnavailable)
	}

	return &SecretKey{secret: key}, nil
}

// LoadSecretKeyFile reads an owner-only regular file without following a symlink.
func LoadSecretKeyFile(path string) (*SecretKey, error) {
	raw, err := readPrivate(path, MaxSecretFileBytes)
	if err != nil {
		return nil, failure(ReasonKeyMaterialUnavailable)
	}
	defer clear(raw)

	return ParseSecretKeyHex(raw)
}

// SSHSIGSignedData frames the SHA-512 digest using SSH length-prefixed strings.
func SSHSIGSignedData(canonical []byte) []byte {
	digest := sha512.Sum512(canonical)
	fields := ssh.Marshal(struct {
		Namespace string
		Reserved  string
		Hash      string
		Digest    []byte
	}{SSHSIGNamespace, "", "sha512", digest[:]})

	return append([]byte("SSHSIG"), fields...)
}

// ParseEd25519PublicKey accepts one option-free OpenSSH public key.
func ParseEd25519PublicKey(line string) (ed25519.PublicKey, error) {
	if len(line) > MaxPublicKeyBytes || !utf8.ValidString(line) || strings.IndexFunc(line, unicode.IsControl) >= 0 ||
		!strings.HasPrefix(line, ssh.KeyAlgoED25519+" ") {
		return nil, failure(ReasonInvalidArgument)
	}
	key, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || len(opts) != 0 || len(rest) != 0 || key.Type() != ssh.KeyAlgoED25519 {
		return nil, failure(ReasonInvalidArgument)
	}
	cryptoKey, ok := key.(ssh.CryptoPublicKey)
	if !ok {
		return nil, failure(ReasonInvalidArgument)
	}
	pub, ok := cryptoKey.CryptoPublicKey().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, failure(ReasonInvalidArgument)
	}

	return pub, nil
}

// VerifyEd25519 verifies a raw Ed25519 SSHSIG signature.
func VerifyEd25519(pub ed25519.PublicKey, canonical, sig []byte) bool {
	return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, SSHSIGSignedData(canonical), sig)
}

// SignEd25519 signs the SSHSIG payload with a validated private key.
func SignEd25519(priv ed25519.PrivateKey, canonical []byte) []byte {
	return ed25519.Sign(priv, SSHSIGSignedData(canonical))
}

// DeriveHKDFKey derives a one-request key. The caller must clear it.
func DeriveHKDFKey(secret *SecretKey, salt []byte) ([]byte, error) {
	if secret == nil || len(secret.secret) != sha256.Size || len(salt) != saltBytes {
		return nil, failure(ReasonKeyMaterialUnavailable)
	}
	key, err := hkdf.Key(sha256.New, secret.secret, salt, HKDFInfo, sha256.Size)
	if err != nil {
		return nil, failure(ReasonInternal)
	}

	return key, nil
}

// SignHKDFHMAC authenticates the canonical envelope with a derived key.
func SignHKDFHMAC(secret *SecretKey, salt, canonical []byte) ([]byte, error) {
	derived, err := DeriveHKDFKey(secret, salt)
	if err != nil {
		return nil, err
	}
	defer clear(derived)
	mac := hmac.New(sha256.New, derived)
	if _, err = mac.Write(canonical); err != nil {
		return nil, failure(ReasonInternal)
	}

	return mac.Sum(nil), nil
}

// VerifyHKDFHMAC compares signatures in constant time.
func VerifyHKDFHMAC(secret *SecretKey, salt, canonical, sig []byte) (bool, error) {
	expected, err := SignHKDFHMAC(secret, salt, canonical)
	if err != nil {
		return false, err
	}
	defer clear(expected)

	return subtle.ConstantTimeCompare(expected, sig) == 1, nil
}

// NewServerTLSConfig restricts both transports to TLS 1.3 and optionally requires mTLS.
func NewServerTLSConfig(cert tls.Certificate, clientCAPEM []byte) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
	}
	if len(clientCAPEM) != 0 {
		cfg.ClientCAs = x509.NewCertPool()
		if !cfg.ClientCAs.AppendCertsFromPEM(clientCAPEM) {
			return nil, failure(ReasonInvalidArgument)
		}
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}

	return cfg, nil
}

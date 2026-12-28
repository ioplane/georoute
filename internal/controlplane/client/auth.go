// Package client signs and sends unary control plane requests.
package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	requestVersion  = "georoute-control-request-v1"
	signatureScheme = "ed25519"
	macScheme       = "hkdf-hmac-sha256"
	redacted        = "[redacted]"
	randomSize      = 16
)

// SecretKey owns mutable private key bytes.
type SecretKey []byte

func (SecretKey) String() string { return redacted }

// GoString hides key material.
func (SecretKey) GoString() string { return redacted }

// Zero clears the key in place.
func (k SecretKey) Zero() { clear(k) }

// Identity selects exactly one signing method.
type Identity struct {
	ReadIdentity func() ([]byte, error)
	Prompt       func(context.Context) ([]byte, error)
	Audience     string
	Principal    string
	KeyID        string
	Fingerprint  string
	Master       SecretKey
}

type signer struct {
	Identity

	private ed25519.PrivateKey
}

func (Identity) String() string { return redacted }

// GoString hides key material.
func (Identity) GoString() string { return redacted }

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (id *signer) headers(ctx context.Context, op string, body []byte, key, trace string) (map[string]string, error) {
	scheme := signatureScheme
	if id.Master != nil {
		scheme = macScheme
	}
	nonce := randomHex(randomSize)
	stamp := time.Now().UTC().Format(time.RFC3339)
	canonical, err := id.canonical(op, body, key, scheme, nonce, stamp)
	if err != nil {
		return nil, err
	}
	h := map[string]string{
		"x-georoute-key-id": id.KeyID, "x-georoute-auth-scheme": scheme,
		"x-georoute-nonce": nonce, "x-georoute-timestamp": stamp, "traceparent": trace,
	}
	if key != "" {
		h["idempotency-key"] = key
	}
	var sig []byte
	if scheme == macScheme {
		salt := make([]byte, randomSize)
		rand.Read(salt)
		h["x-georoute-salt"] = hex.EncodeToString(salt)
		sig, err = id.Master.mac(salt, canonical)
	} else {
		sig, err = id.sign(ctx, signedData(canonical))
	}
	if err != nil {
		return nil, err
	}
	h["x-georoute-signature"] = hex.EncodeToString(sig)
	return h, nil
}

func (id Identity) canonical(op string, body []byte, key, scheme, nonce, stamp string) ([]byte, error) {
	digest := sha256.Sum256(body)
	// Fixed ASCII names and string values make deterministic JSON canonical.
	data, err := json.Marshal(map[string]string{
		"version": requestVersion, "audience": id.Audience,
		"principal": id.Principal, "key_id": id.KeyID, "auth_scheme": scheme, "operation": op,
		"body_sha256": hex.EncodeToString(digest[:]), "timestamp": stamp, "nonce": nonce, "idempotency_key": key,
	},
		json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("canonical request: %w", err)
	}
	return data, nil
}

func (k SecretKey) mac(salt, data []byte) ([]byte, error) {
	if len(k) != sha256.Size {
		return nil, ErrInput
	}
	derived, err := hkdf.Key(sha256.New, []byte(k), salt, requestVersion, sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("derive MAC key: %w", err)
	}
	defer clear(derived)
	m := hmac.New(sha256.New, derived)
	m.Write(data)
	return m.Sum(nil), nil
}

func signedData(data []byte) []byte {
	digest := sha512.Sum512(data)
	fields := ssh.Marshal(struct {
		Namespace, Reserved, Hash string
		Digest                    []byte
	}{"georoute-control-v1", "", "sha512", digest[:]})
	return append([]byte("SSHSIG"), fields...)
}

// Close erases the signing material owned by this invocation.
func (id *signer) Close() {
	clear(id.private)
	id.private = nil
	id.Master.Zero()
	id.Master = nil
	id.ReadIdentity = nil
	id.Prompt = nil
}

func (id *signer) sign(ctx context.Context, data []byte) ([]byte, error) {
	if id.private != nil {
		return ed25519.Sign(id.private, data), nil
	}
	if socket := os.Getenv("SSH_AUTH_SOCK"); socket != "" {
		if runtime.GOOS == "windows" {
			return nil, ErrInput
		}
		sig, err := id.agentSign(ctx, socket, data)
		if sig != nil || err != nil {
			return sig, err
		}
	}
	if err := id.unlock(ctx); err != nil {
		return nil, err
	}
	return ed25519.Sign(id.private, data), nil
}

func (id *signer) unlock(ctx context.Context) error {
	if id.ReadIdentity == nil || id.Prompt == nil {
		return ErrAuth
	}
	raw, err := id.ReadIdentity()
	defer clear(raw)
	if err != nil {
		return err
	}
	if !validHeader(raw) {
		return ErrInput
	}
	pass, err := id.Prompt(ctx)
	defer clear(pass)
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("prompt: %w", err)
	}
	if ctx.Err() != nil {
		return fmt.Errorf("prompt: %w", ctx.Err())
	}
	if err != nil {
		return ErrAuth
	}
	private, err := ssh.ParseRawPrivateKeyWithPassphrase(raw, pass)
	if err != nil {
		return ErrAuth
	}
	key, ok := private.(*ed25519.PrivateKey)
	if !ok {
		return ErrAuth
	}

	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil || ssh.FingerprintSHA256(pub) != id.Fingerprint {
		clear(*key)
		return ErrAuth
	}
	id.private = *key
	return nil
}

func (id Identity) agentSign(ctx context.Context, path string, data []byte) ([]byte, error) {
	conn, err := new(net.Dialer).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, nil
	} // fail-silent-ok: unavailable agent permits file fallback
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() {
		if closeErr := conn.Close(); closeErr != nil {
			return
		} // fail-silent-ok: cancellation only
	})
	defer stop()
	a := agent.NewClient(conn)
	keys, err := a.List()
	if err != nil {
		return nil, ErrAuth
	}
	for _, k := range keys {
		if ssh.FingerprintSHA256(k) != id.Fingerprint {
			continue
		}
		if k.Type() != ssh.KeyAlgoED25519 {
			return nil, ErrAuth
		}
		sig, e := a.Sign(k, data)
		if e != nil || sig.Format != ssh.KeyAlgoED25519 || len(sig.Blob) != ed25519.SignatureSize {
			return nil, ErrAuth
		}
		return sig.Blob, nil
	}
	return nil, nil // fail-silent-ok: absent key permits file fallback
}

func validHeader(raw []byte) bool {
	const magic = "openssh-key-v1\x00"

	block, rest := pem.Decode(raw)
	if block == nil {
		return false
	}
	defer clear(block.Bytes)
	if !bytes.HasPrefix(raw, []byte("-----BEGIN OPENSSH PRIVATE KEY-----")) ||
		bytes.Count(raw, []byte("-----BEGIN ")) != 1 {
		return false
	}
	if block.Type != "OPENSSH PRIVATE KEY" || len(rest) != 0 || !bytes.HasPrefix(block.Bytes, []byte(magic)) {
		return false
	}
	var header struct { //nolint:govet // OpenSSH wire field order is fixed.
		Cipher    string
		KDF       string
		Options   []byte
		Count     uint32
		Public    []byte
		Encrypted []byte
	}
	if ssh.Unmarshal(block.Bytes[len(magic):], &header) != nil || header.KDF != "bcrypt" || header.Count != 1 ||
		!validCipher(header.Cipher, header.Encrypted) {
		return false
	}
	pub, err := ssh.ParsePublicKey(header.Public)
	if err != nil || pub.Type() != ssh.KeyAlgoED25519 {
		return false
	}
	return validCost(header.Options)
}

func validCipher(cipher string, encrypted []byte) bool {
	const blockSize = 16
	return (cipher == "aes256-ctr" || cipher == "aes256-cbc") && len(encrypted) > 0 && len(encrypted)%blockSize == 0
}

func validCost(raw []byte) bool {
	const maxRounds = 1024
	var options struct {
		Salt   []byte
		Rounds uint32
	}
	return ssh.Unmarshal(raw, &options) == nil &&
		len(options.Salt) > 0 && options.Rounds > 0 && options.Rounds <= maxRounds
}

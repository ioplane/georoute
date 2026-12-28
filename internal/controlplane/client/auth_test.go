package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"testing"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"
)

// Independent RFC 8032 and HKDF vectors shared with the server tests.
const (
	canon1    = `{"audience":"exit-lab","auth_scheme":"ed25519","body_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","idempotency_key":"","key_id":"op-alice-2026","nonce":"000102030405060708090a0b0c0d0e0f","operation":"GET /v1/status?country=UZ","principal":"alice","timestamp":"2026-12-28T12:00:00Z","version":"georoute-control-request-v1"}`
	sshHex    = "5353485349470000001367656f726f7574652d636f6e74726f6c2d76310000000000000006736861353132000000409c0288db81630afba8b92fae0e67efc7ad66bad4f0841654d619233aaf37c76b794d71f704671f282feca4093dd258b783917621f5cd7555b57d92e609ea616c"
	masterHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	saltHex   = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
	canon2    = `{"audience":"exit-lab","auth_scheme":"hkdf-hmac-sha256","body_sha256":"e2b1479a8d9ee36de02c700ea4fb283a16f31aac92cf4d049eb6bf28158d5883","idempotency_key":"0b0f1c52-6a53-4f3f-8f0e-2d1c3b4a5968","key_id":"ci-bot-2026","nonce":"0f0e0d0c0b0a09080706050403020100","operation":"POST /v1/runs","principal":"ci-deploy","timestamp":"2026-12-28T12:00:05Z","version":"georoute-control-request-v1"}`
	macHex    = "5af2e23f5143418259aed46c88828be33ce8c34d6d56dc7a4f3ec0dc65b9ec3e"
	idemID    = "0b0f1c52-6a53-4f3f-8f0e-2d1c3b4a5968"
	seedHex   = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	sigHex    = "fda12d3441859870ce4ff4b7ce1c16841ef23e6e8efaebdf24c3ec065e2be622" +
		"41adba00324639a22e78cab06114b08b445926583ed65563650602df8bfc980d"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func decode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	check(t, err)
	return b
}

func TestSignatures(t *testing.T) {
	defer goleak.VerifyNone(t)
	id := Identity{Audience: "exit-lab", Principal: "alice", KeyID: "op-alice-2026"}
	msg, err := id.canonical("GET /v1/status?country=UZ", nil, "", signatureScheme, "000102030405060708090a0b0c0d0e0f", "2026-12-28T12:00:00Z")
	check(t, err)
	if string(msg) != canon1 || hex.EncodeToString(signedData(msg)) != sshHex {
		t.Fatal("canonical mismatch")
	}
	key := ed25519.NewKeyFromSeed(decode(t, seedHex))
	if hex.EncodeToString(ed25519.Sign(key, signedData(msg))) != sigHex {
		t.Fatal("signature")
	}
	master := SecretKey(decode(t, masterHex))
	tag, err := master.mac(decode(t, saltHex), []byte(canon2))
	check(t, err)
	if hex.EncodeToString(tag) != macHex {
		t.Fatal("MAC")
	}
	id.Master = master
	for _, v := range []any{master, id, signer{Identity: id}, &Client{id: signer{Identity: id}}} {
		if fmt.Sprintf("%v %+v %#v %s", v, v, v, v) != "[redacted] [redacted] [redacted] [redacted]" {
			t.Fatal("disclosure")
		}
	}
	master.Zero()
	if !bytes.Equal(master, make([]byte, len(master))) {
		t.Fatal("not cleared")
	}
}

func TestFileSigner(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	public, err := ssh.NewPublicKey(pub)
	check(t, err)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(key, "", []byte("test"))
	check(t, err)
	var id signer
	id.Identity = Identity{
		Fingerprint: ssh.FingerprintSHA256(public), ReadIdentity: func() ([]byte, error) { return pem.EncodeToMemory(block), nil },
		Prompt: func(context.Context) ([]byte, error) { return []byte("test"), nil },
	}
	headers, err := id.headers(t.Context(), "GET /v1/health", nil, "", "")
	check(t, err)
	if len(headers["x-georoute-signature"]) != 128 || headers["x-georoute-salt"] != "" {
		t.Fatal(headers)
	}
	alias := id.private
	c := &Client{id: id, web: new(http.Client)}
	check(t, c.Close())
	if len(alias) != ed25519.PrivateKeySize || !bytes.Equal(alias, make([]byte, len(alias))) {
		t.Fatal("private key not cleared")
	}
	id.private = nil
	id.Prompt = func(context.Context) ([]byte, error) { return nil, ErrAuth }
	if _, err = id.sign(t.Context(), nil); Classify(err).Code != Denied {
		t.Fatal(err)
	}
	block, err = ssh.MarshalPrivateKey(key, "")
	check(t, err)
	id.Prompt = func(context.Context) ([]byte, error) { t.Fatal("unexpected password prompt"); return nil, ErrAuth }
	if _, err = id.sign(t.Context(), nil); Classify(err).Code != Input {
		t.Fatal(err)
	}
	for _, kdf := range []string{"bcrypt", "scrypt", "none"} {
		opts := ssh.Marshal(struct {
			Salt   []byte
			Rounds uint32
		}{[]byte("salt"), 1025})
		fields := ssh.Marshal(struct { //nolint:govet // Preserve OpenSSH wire order.
			Cipher, KDF    string
			Options        []byte
			Count          uint32
			Pub, Encrypted []byte
		}{
			"aes256-ctr", kdf, opts, 1, public.Marshal(), make([]byte, 16),
		})
		block.Bytes = append([]byte("openssh-key-v1\x00"), fields...)
		if _, err = id.sign(t.Context(), nil); Classify(err).Code != Input {
			t.Fatal(err)
		}
	}
}

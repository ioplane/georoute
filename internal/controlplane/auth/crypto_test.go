package auth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"
)

// Independent Python known-answer vectors.
const (
	emptyDigest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	canon1      = `{"audience":"exit-lab","auth_scheme":"ed25519","body_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","idempotency_key":"","key_id":"op-alice-2026","nonce":"000102030405060708090a0b0c0d0e0f","operation":"GET /v1/status?country=UZ","principal":"alice","timestamp":"2026-12-28T12:00:00Z","version":"georoute-control-request-v1"}`
	sshHex      = "5353485349470000001367656f726f7574652d636f6e74726f6c2d76310000000000000006736861353132000000409c0288db81630afba8b92fae0e67efc7ad66bad4f0841654d619233aaf37c76b794d71f704671f282feca4093dd258b783917621f5cd7555b57d92e609ea616c"
	sshDigest   = "4843ab6a1bd6f2abad18bf391054dfa1a5b69e665e0ff3acafa123f834a8ae86"
	body2       = `{"country":"UZ","target":"frr","dry_run":true,"reason":"Check the new source"}`
	bodyDigest2 = "e2b1479a8d9ee36de02c700ea4fb283a16f31aac92cf4d049eb6bf28158d5883"
	masterHex   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	saltHex     = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
	canon2      = `{"audience":"exit-lab","auth_scheme":"hkdf-hmac-sha256","body_sha256":"e2b1479a8d9ee36de02c700ea4fb283a16f31aac92cf4d049eb6bf28158d5883","idempotency_key":"0b0f1c52-6a53-4f3f-8f0e-2d1c3b4a5968","key_id":"ci-bot-2026","nonce":"0f0e0d0c0b0a09080706050403020100","operation":"POST /v1/runs","principal":"ci-deploy","timestamp":"2026-12-28T12:00:05Z","version":"georoute-control-request-v1"}`
	derivedHex  = "a5f38b32f168ac4a4271011203addf912dafa6d86afffeba84a9dbad9985fc54"
	macHex      = "5af2e23f5143418259aed46c88828be33ce8c34d6d56dc7a4f3ec0dc65b9ec3e"
	// The supplied tag does not authenticate the exact CANON2 bytes.
	suppliedTag = "407c4e4da03a6f121d4aba5b5fd93ef3ba405374bb44493ea2a1e3efe773070d"
	idemID      = "0b0f1c52-6a53-4f3f-8f0e-2d1c3b4a5968"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantReason(t *testing.T, err error, want ErrorReason) {
	t.Helper()
	var problem *Error
	if !errors.As(err, &problem) || problem.Reason != want {
		t.Fatalf("got %v, want %s", err, want)
	}
}

func keyPair(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	key, err := ssh.NewPublicKey(pub)
	check(t, err)

	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n"), priv
}

// The pure-Python RFC 8032 section 6 and OpenSSH PROTOCOL.sshsig oracle
// checked the empty message against RFC 8032 section 7.1 vector 1 before signing CANON1.
func testEd25519KnownAnswer(t *testing.T) {
	const (
		seedHex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
		pubLine = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea"
		pubHex  = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
		sigHex  = "fda12d3441859870ce4ff4b7ce1c16841ef23e6e8efaebdf24c3ec065e2be622" +
			"41adba00324639a22e78cab06114b08b445926583ed65563650602df8bfc980d"
	)
	pub, err := ParseEd25519PublicKey(pubLine)
	check(t, err)
	if hex.EncodeToString(pub) != pubHex {
		t.Fatal("OpenSSH public key mismatch")
	}
	msg := []byte(canon1)
	framed := SSHSIGSignedData(msg)
	if hex.EncodeToString(framed) != sshHex || BodyDigestHex(framed) != sshDigest {
		t.Fatal("SSHSIG framing mismatch")
	}
	sig, err := hex.DecodeString(sigHex)
	check(t, err)
	if !VerifyEd25519(pub, msg, sig) {
		t.Fatal("reference signature rejected")
	}
	seed, err := hex.DecodeString(seedHex)
	check(t, err)
	priv := ed25519.NewKeyFromSeed(seed)
	const emptySigHex = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
		"5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
	wantEmptySig, err := hex.DecodeString(emptySigHex)
	check(t, err)
	if !bytes.Equal(ed25519.Sign(priv, nil), wantEmptySig) {
		t.Fatal("RFC 8032 empty-message signature mismatch")
	}
	if !ed25519.Verify(pub, nil, wantEmptySig) {
		t.Fatal("RFC 8032 empty-message signature rejected")
	}
	if !bytes.Equal(SignEd25519(priv, msg), sig) {
		t.Fatal("SSHSIG signature mismatch")
	}
	sig[0] ^= 1
	if VerifyEd25519(pub, msg, sig) {
		t.Fatal("changed signature accepted")
	}

	s := openTest(t, t.TempDir(), StoreOptions{})
	file, _ := admins(t, "key")
	file.Keys[0].KeyID = "op-alice-2026"
	file.Keys[0].PublicKey = pubLine
	path := filepath.Join(t.TempDir(), "admins.json")
	writeAdmins(t, path, file)
	ok, err := s.BootstrapKeys(path)
	check(t, err)
	if !ok {
		t.Fatal("bootstrap skipped")
	}
	a := Authenticator{Store: s, Audience: "exit-lab"}
	h := readHeaders()
	h["x-georoute-key-id"] = []string{file.Keys[0].KeyID}
	h["x-georoute-nonce"] = []string{"000102030405060708090a0b0c0d0e0f"}
	h["x-georoute-signature"] = []string{sigHex}
	_, err = a.VerifyAndAuthorize(AuthRequest{
		Operation: OpGetStatus, SignedOperation: "GET /v1/status?country=UZ",
		Headers: h, WireProtocol: WireProtocolHTTPJSON,
	})
	check(t, err)
}

func TestKnownAnswers(t *testing.T) {
	t.Run("Ed25519", testEd25519KnownAnswer)
	if BodyDigestHex(nil) != emptyDigest || BodyDigestHex([]byte(body2)) != bodyDigest2 {
		t.Fatal("body digest mismatch")
	}
	for _, vector := range []string{canon1, canon2} {
		var req CanonicalRequest
		check(t, json.Unmarshal([]byte(vector), &req))
		req.Version = ""
		data, err := BuildCanonicalRequest(req)
		check(t, err)
		if string(data) != vector {
			t.Fatalf("canonical mismatch: %s", data)
		}
	}
	secret, err := ParseSecretKeyHex([]byte(masterHex + "\n"))
	check(t, err)
	defer secret.Zero()
	salt, err := hex.DecodeString(saltHex)
	check(t, err)
	derived, err := DeriveHKDFKey(secret, salt)
	check(t, err)
	defer clear(derived)
	mac, err := SignHKDFHMAC(secret, salt, []byte(canon2))
	check(t, err)
	if hex.EncodeToString(derived) != derivedHex || hex.EncodeToString(mac) != macHex {
		t.Fatal("HKDF or HMAC mismatch")
	}
	bad, err := hex.DecodeString(suppliedTag)
	check(t, err)
	ok, err := VerifyHKDFHMAC(secret, salt, []byte(canon2), bad)
	check(t, err)
	if ok {
		t.Fatal("mismatched tag accepted")
	}
	ok, err = VerifyHKDFHMAC(secret, salt, []byte(canon2), mac)
	check(t, err)
	if !ok {
		t.Fatal("valid HMAC rejected")
	}
	salt[0] ^= 1
	ok, err = VerifyHKDFHMAC(secret, salt, []byte(canon2), mac)
	check(t, err)
	if ok {
		t.Fatal("changed salt accepted")
	}
}

func TestSecretAndPublicKey(t *testing.T) {
	for _, raw := range []string{"", masterHex + "\r", masterHex + "\n\n", masterHex[:63] + "z"} {
		_, err := ParseSecretKeyHex([]byte(raw))
		wantReason(t, err, ReasonKeyMaterialUnavailable)
	}
	key, err := ParseSecretKeyHex([]byte(masterHex))
	check(t, err)
	for _, format := range []string{"%s", "%v", "%+v", "%#v"} {
		if fmt.Sprintf(format, key) != "[redacted]" {
			t.Fatal("unredacted secret")
		}
	}
	buf := key.secret
	key.Zero()
	if key.secret != nil || !bytes.Equal(buf, make([]byte, 32)) {
		t.Fatal("secret retained")
	}
	_, err = VerifyHKDFHMAC(key, nil, nil, nil)
	wantReason(t, err, ReasonKeyMaterialUnavailable)
	line, priv := keyPair(t)
	pub, err := ParseEd25519PublicKey(line + " comment")
	check(t, err)
	sig := SignEd25519(priv, []byte(canon1))
	if !VerifyEd25519(pub, []byte(canon1), sig) || VerifyEd25519(pub, []byte(canon2), sig) || VerifyEd25519(nil, nil, nil) {
		t.Fatal("wrong signature decision")
	}
	for _, input := range []string{
		"", "ssh-ed25519 malformed", "ssh-rsa invalid", "restrict " + line,
		line + " \xff", line + " \x00", line + "\n", line + " \x7f", line + " \u0085", line + strings.Repeat("a", 4096),
	} {
		_, err = ParseEd25519PublicKey(input)
		wantReason(t, err, ReasonInvalidArgument)
	}
}

func TestTLS(t *testing.T) {
	var cert tls.Certificate
	cfg, err := NewServerTLSConfig(cert, nil)
	check(t, err)
	if cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 || cfg.ClientAuth != tls.NoClientCert {
		t.Fatal("unexpected TLS policy")
	}
	_, err = NewServerTLSConfig(cert, []byte("bad"))
	wantReason(t, err, ReasonInvalidArgument)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, priv)
	check(t, err)
	cfg, err = NewServerTLSConfig(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	check(t, err)
	if cfg.ClientAuth != tls.RequireAndVerifyClientCert || cfg.ClientCAs == nil {
		t.Fatal("missing client verification")
	}
}

func FuzzVerifyCanonicalRequest(f *testing.F) {
	f.Add("GET /v1/status", []byte(""), []byte("bad signature"))
	priv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	f.Fuzz(func(t *testing.T, op string, body, sig []byte) {
		data, err := BuildCanonicalRequest(CanonicalRequest{Operation: op, BodySHA256: BodyDigestHex(body)})
		if err != nil {
			wantReason(t, err, ReasonInvalidArgument)

			return
		}
		if VerifyEd25519(pub, data, sig) != ed25519.Verify(pub, SSHSIGSignedData(data), sig) {
			t.Fatal("verification mismatch")
		}
	})
}

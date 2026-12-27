package manifest

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestRFC5869A1(t *testing.T) {
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	salt := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	info := "\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9"
	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil || hex.EncodeToString(prk) != "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5" {
		t.Fatalf("PRK %x: %v", prk, err)
	}
	okm, err := hkdf.Key(sha256.New, ikm, salt, info, 42)
	if err != nil || hex.EncodeToString(okm) != "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865" {
		t.Fatalf("OKM %x: %v", okm, err)
	}
}

func TestRFC8785(t *testing.T) {
	raw := `{"\u20ac":5,"\r":1,"\ufb33":7,"1":2,"\ud83d\ude00":6,"\u0080":3,"\u00f6":4}`
	want := `{"\r":1,"1":2,"` + "\u0080" + `":3,"ö":4,"€":5,"😀":6,"דּ":7}`
	got, err := Canonical([]byte(raw))
	if err != nil || string(got) != want {
		t.Fatalf("%s: %v", got, err)
	}
	for _, bad := range []string{"", "NaN", "Inf", "1.0", "[1e0]", "9007199254740993", `{"x":1,"\u0078":2}`, `"\ud800"`, "{} {}"} {
		_, invalidErr := Canonical([]byte(bad))
		if invalidErr == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestAuthentication(t *testing.T) {
	k, err := ParseKey([]byte(strings.Repeat("ab", 32)))
	if err != nil {
		t.Fatal(err)
	}
	const redacted = "[redacted]"
	if k.String() != redacted || fmt.Sprintf("%#v", k) != redacted || fmt.Sprintf("%#v", *k) != redacted {
		t.Fatal("unredacted key")
	}
	feed := []byte(`{"a":1,"b":[2]}`)
	raw, err := k.Sign(feed)
	if err != nil {
		t.Fatal(err)
	}
	err = k.Verify([]byte(`{ "b":[2], "a":1 }`), raw)
	if err != nil {
		t.Fatal(err)
	}
	second, err := k.Sign(feed)
	if err != nil || bytes.Equal(raw, second) {
		t.Fatalf("salt reuse: %v", err)
	}
	other, err := ParseKey([]byte(strings.Repeat("cd", 32)))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Zero()
	if other.Verify(feed, raw) == nil || k.Verify([]byte(`{"a":2,"b":[2]}`), raw) == nil {
		t.Fatal("wrong key or feed accepted")
	}
	var e envelope
	err = json.Unmarshal(raw, &e)
	if err != nil {
		t.Fatal(err)
	}
	salt, err := hex.DecodeString(e.Salt)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := k.tag(sha256.Sum256(feed), salt, "other")
	if err != nil {
		t.Fatal(err)
	}
	salt[0] ^= 1
	for _, bad := range []envelope{
		{Digest: e.Digest, Salt: hex.EncodeToString(salt), MAC: e.MAC},
		{Digest: e.Digest, Salt: e.Salt, MAC: e.MAC[:62]},
		{Digest: e.Digest, Salt: e.Salt, MAC: hex.EncodeToString(wrong)},
	} {
		data, encodeErr := bad.encode()
		if encodeErr != nil || k.Verify(feed, data) == nil {
			t.Fatalf("bad envelope: %v", encodeErr)
		}
	}
	buf := k.secret
	k.Zero()
	if !bytes.Equal(buf, make([]byte, 32)) || k.Verify(feed, raw) == nil {
		t.Fatal("key still active")
	}
}

func TestVerifyPairRequiresStableManifest(t *testing.T) {
	t.Parallel()
	key, err := ParseKey([]byte(strings.Repeat("ab", 32)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Zero)
	feed := []byte(`{"prefix":"203.0.113.0/24"}`)
	first, err := key.Sign(feed)
	if err != nil {
		t.Fatal(err)
	}
	next, err := key.Sign(feed)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		want   error
		name   string
		second []byte
		failAt int
		reads  int
	}{
		{nil, "stable", first, 0, 3},
		{ErrInvalid, "new signature for identical payload", next, 0, 3},
		{io.ErrUnexpectedEOF, "first manifest", first, 1, 1},
		{io.ErrUnexpectedEOF, "feed", first, 2, 2},
		{io.ErrUnexpectedEOF, "second manifest", first, 3, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reads := 0
			read := func(kind string) ([]byte, error) {
				reads++
				if reads > tc.reads || kind != []string{"manifest", "feed", "manifest"}[reads-1] {
					t.Fatalf("unexpected read %d of %s", reads, kind)
				}
				if reads == tc.failAt {
					return nil, io.ErrUnexpectedEOF
				}

				return [][]byte{first, feed, tc.second}[reads-1], nil
			}
			got := key.VerifyPair(
				func() ([]byte, error) { return read("manifest") },
				func() ([]byte, error) { return read("feed") },
			)
			if !errors.Is(got, tc.want) || reads != tc.reads {
				t.Fatalf("reads=%d, err=%v, want %v", reads, got, tc.want)
			}
		})
	}
}

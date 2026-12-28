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
	"net/netip"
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

func domainTestKey(t *testing.T) *Key {
	t.Helper()
	key, err := ParseKey([]byte("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Zero)

	return key
}

func TestDomainKATVectors(t *testing.T) {
	t.Parallel()
	key := domainTestKey(t)
	const saltHex = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		t.Fatal(err)
	}
	const header = `{"record":"header","schema_version":2}` + "\n"
	for _, tc := range []struct {
		domain  Domain
		payload string
		digest  string
		mac     string
	}{
		{
			DomainGoBGPV1, `{"country":"UZ","schema_version":1}`,
			"cc1cb653ebcca26f2e2536398a414b20d269c610a4a8e981a97ccd4be9f53224",
			"f4a4b2bed274e4449ca7ae0db8b13eb11e5e25344669d92e9e59378aa7c6102e",
		},
		{
			DomainGoBGPV2JSON, `{"country":"UZ","schema_version":2}`,
			"cbc3e02f2c7e30f69a5cc7bf6cf77451cc434af4cdc21f830f26a721389113b8",
			"aa42db6e0ea8e9e41646d9d3180133307fbe8ce6093d5a33a44f8517e832be35",
		},
		{
			DomainGoBGPV2NDJSON, header + `{"record":"trailer","policy_records":0}` + "\n",
			"27d37ed0f5bc2a0748a0371c1232a758967a7eda3c7ec26356c87bf15969ef27",
			"cbe92efd70f7bc8818d071ac4ad6f6300340199284728bcbe9a5f67c9b1d2cb1",
		},
		{
			DomainGoBGPV2NDJSON, header + `{"policy_records":0,"record":"trailer"}` + "\n",
			"023aa76856da8915c545052d4bc82165f73208fb36b93457e6523de5463aa061",
			"c0c352d9f5122c2e65e401d7840d40944b9a09df443dccf8c2eb8c6d20e3c027",
		},
		{
			DomainGoBGPV2NDJSON, canonicalNDJSON,
			"22dd59815e1c2dd4e3de46664ed761227bebe1dcc6b4c2fc695ef738819b8300",
			"41cf808bef4ad2b724b7e1e83a0f0bb4cef2552f23fb7ae7b6f0ef58eb45d62b",
		},
		// Keep the original private-address fixture only as a digest.
		{
			DomainOcservV1, "",
			"26c72bf1894de2c892ef9183b1ad7985493c8c69f02cf16c5dab4a3086202c4f",
			"020a6e21b95296ba1dd831caab55c21046074ecfc6a16b2bc0bd47c3e96a5463",
		},
		{
			DomainOcservV1, "# georoute target=ocserv schema=1 country=UZ group=uz-split expansion=0\n" +
				"route = 192.0.2.0/25\nno-route = 198.51.100.0/24\n",
			"8a1365708231df11d5f474e1f753eacc6bbde2d6de16e14a773d5db2588dfdca",
			"aed448aec259183ff68be8f88aac97d743be1f3df03f9d7dc65af0067764b213",
		},
	} {
		digest, decodeErr := hex.DecodeString(tc.digest)
		if decodeErr != nil || len(digest) != sha256.Size {
			t.Fatalf("invalid oracle digest: %v", decodeErr)
		}
		tag, tagErr := key.tag([sha256.Size]byte(digest), salt, tc.domain)
		if tagErr != nil || hex.EncodeToString(tag) != tc.mac {
			t.Fatalf("%s tag %x: %v", tc.domain, tag, tagErr)
		}
		if tc.payload == "" {
			continue
		}
		feed := []byte(tc.payload)
		if sum := sha256.Sum256(feed); !bytes.Equal(sum[:], digest) {
			t.Fatalf("%s digest %x", tc.domain, sum)
		}
		raw := []byte(`{"hmacSha256":"` + tc.mac + `","salt":"` + saltHex + `","sha256":"` + tc.digest + `"}`)
		var want error
		// Both two-line oracles authenticate at the MAC layer only.
		if tc.domain == DomainGoBGPV2NDJSON && tc.payload != canonicalNDJSON {
			want = ErrInvalid
		}
		if verifyErr := key.VerifyForDomain(tc.domain, feed, raw); !errors.Is(verifyErr, want) {
			t.Fatalf("%s verification: %v, want %v", tc.domain, verifyErr, want)
		}
	}
}

const (
	canonicalNDJSON = `{"country":"UZ","family":"all","generated_at_utc":"2026-12-28T00:00:00Z","local_pref":200,` +
		`"next_hops":{"ipv4":"203.0.113.1","ipv6":"2001:db8:ffff::1"},"policies":["201"],"record":"header","schema_version":2}
{"communities":["64496:201"],"counts":{"ipv4":1,"ipv6":1},"ipv4_prefixes":["192.0.2.0/25"],` +
		`"ipv6_prefixes":["2001:db8:1::/48"],"policy":"201","record":"policy","role":"access",` +
		`"sha256":"c7d2fc5f0be43b6e92a2b7a4fec125ad1d232382f0f1868ebf6405fb39dfc893"}
{"counts":{"blocked":{"ipv4":1,"ipv6":0},"excluded":{"ipv4":1,"ipv6":0},"ipv4":1,"ipv6":1},` +
		`"policy_records":1,"record":"trailer","sha256":"08a1fdafa973414ef3c0589b2a3b73e6ade9ebfd372465b6dfb17d14b05565fb"}
`
	profileHeader = "# georoute target=ocserv schema=1 country=UZ group=uz-split expansion=0\n"
	profileRoute  = "route = 192.0.2.0/25\n"
	headerLine    = `{"record":"header"}` + "\n"
	policyLine    = `{"record":"policy"}` + "\n"
	trailerLine   = `{"record":"trailer"}` + "\n"
)

func TestDomainSeparation(t *testing.T) {
	t.Parallel()
	key := domainTestKey(t)
	domains := [...]Domain{DomainGoBGPV1, DomainGoBGPV2JSON, DomainGoBGPV2NDJSON, DomainOcservV1}
	for _, signer := range domains {
		var feed []byte
		switch signer {
		case DomainGoBGPV1, DomainGoBGPV2JSON:
			feed = []byte("{}\n")
		case DomainGoBGPV2NDJSON:
			feed = []byte(canonicalNDJSON)
		case DomainOcservV1:
			feed = []byte(profileHeader + profileRoute)
		}
		raw, err := key.SignForDomain(signer, feed)
		if err != nil {
			t.Fatal(err)
		}
		for _, verifier := range domains {
			var want error
			if signer != verifier {
				want = ErrInvalid
			}
			got := key.VerifyPairForDomain(verifier,
				func() ([]byte, error) { return bytes.Clone(raw), nil },
				func() ([]byte, error) { return bytes.Clone(feed), nil })
			if !errors.Is(got, want) {
				t.Errorf("%s -> %s: %v, want %v", signer, verifier, got, want)
			}
		}
	}
}

func TestDomainFraming(t *testing.T) {
	t.Parallel()
	key := domainTestKey(t)
	for domain, invalid := range map[Domain][]string{
		DomainGoBGPV1:     {"null", "1", "[]", `"x"`},
		DomainGoBGPV2JSON: {"null", "1", "[]", `"x"`},
		DomainGoBGPV2NDJSON: {
			headerLine + trailerLine, headerLine + strings.Repeat(policyLine, 4) + trailerLine,
			headerLine, headerLine + policyLine, headerLine + trailerLine + trailerLine,
			headerLine + trailerLine + policyLine, policyLine + trailerLine,
			headerLine + headerLine + trailerLine, headerLine + "{}\n" + trailerLine,
			headerLine + `{"record":1}` + "\n" + trailerLine,
			headerLine + `{"record":"unknown"}` + "\n" + trailerLine,
			headerLine + `{"Record":"policy"}` + "\n" + trailerLine,
			headerLine + `{"record": "policy"}` + "\n" + trailerLine,
			"", "{}", "{}\r\n", "\ufeff{}\n", "\n", "{}\n\n", "{\"z\":0,\"a\":1}\n",
			"1.0\n", "9007199254740992\n", "\xff\n", "null\n", "1\n", "[]\n", "\"x\"\n", "{}\nnull\n",
		},
		DomainOcservV1: {
			profileHeader + "no-route = 2001:db8::/48\n",
			profileHeader + profileRoute + "no-route = 192.0.2.128/25\nroute = 2001:db8::/48\n",
			profileHeader + "route = 2001:db8::/48\n" + profileRoute,
			profileHeader + profileRoute + "no-route = 2001:db8::/48\nno-route = 192.0.2.128/25\n",
			profileHeader + "route = " + netip.PrefixFrom(netip.AddrFrom4([4]byte{}), 0).String() + "\n",
			profileHeader + "route = 192.0.2.1/25\n",
			profileHeader + "route = 2001:0db8::/32\n",
			profileHeader + "route = 198.51.100.0/24\n" + profileRoute,
			profileHeader + profileRoute + profileRoute,
			profileHeader + profileRoute + "route = 192.0.2.64/26\n",
			profileHeader + profileRoute + "route = 192.0.2.128/25\n",
			profileHeader + profileRoute + "route = 2001:db8::/33\nroute = 2001:db8:8000::/33\n",
			profileHeader + profileRoute + "no-route = 192.0.2.128/25\nno-route = 192.0.2.128/25\n",
			profileHeader + profileRoute + "no-route = 192.0.2.0/25\n",
			profileHeader + "route = 192.0.2.0/24\nno-route = 192.0.2.0/25\n",
			profileHeader + profileRoute + "no-route = 192.0.2.0/24\n",
			profileHeader + "route = 2001:db8::/48\nno-route = 2001:db8::/48\n",
			profileHeader + "route = 2001:db8::/32\nno-route = 2001:db8:1::/48\n",
			profileHeader + "route = 2001:db8:1::/48\nno-route = 2001:db8::/32\n",
			profileHeader + profileRoute + "route = 2001:db8::/32\n" +
				"no-route = 198.51.100.0/24\nno-route = 2001:db8:1::/48\n",
			profileHeader + profileRoute + "no-route = 2001:db8:1::/48\nno-route = 2001:db8::/48\n",
			profileHeader + profileRoute + "no-route = 2001:db8::/32\nno-route = 2001:db8:1::/48\n",
			profileHeader + "route = ::ffff:192.0.2.0/120\n",
			"{}\n", profileRoute, profileHeader, profileHeader + "route = \n", profileHeader + "other = 192.0.2.0/25\n",
			strings.Replace(profileHeader, "UZ", "Uz", 1) + profileRoute,
			strings.Replace(profileHeader, "uz-split", ".bad", 1) + profileRoute,
			strings.Replace(profileHeader, "uz-split", strings.Repeat("a", 65), 1) + profileRoute,
			profileHeader + profileRoute + "\n", profileHeader + "route = 192.0.2.0/25 \n",
			"", "route", "route\r\n", "\ufeffroute\n", "\xff\n", "\n", "route = 192.0.2.0/25\n\n",
			"route = 192.0.2.0/25 \n", "route = 192.0.2.0/25\t\n", "# header \nroute = 192.0.2.0/25\n",
		},
	} {
		var valid string
		switch domain {
		case DomainGoBGPV1, DomainGoBGPV2JSON:
			valid = "{}\n"
		case DomainGoBGPV2NDJSON:
			valid = headerLine + strings.Repeat(policyLine, 3) + trailerLine
		case DomainOcservV1:
			valid = profileHeader + "route = 198.51.100.0/24\nroute = 2001:db8::/48\n" +
				"no-route = 192.0.2.0/25\nno-route = 192.0.2.128/25\nno-route = 2001:db8:1::/48\n"
		}
		raw, err := key.SignForDomain(domain, []byte(valid))
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range invalid {
			if _, signErr := key.SignForDomain(domain, []byte(bad)); !errors.Is(signErr, ErrInvalid) {
				t.Errorf("%s signed %q: %v", domain, bad, signErr)
			}
			if verifyErr := key.VerifyForDomain(domain, []byte(bad), raw); !errors.Is(verifyErr, ErrInvalid) {
				t.Errorf("%s verified %q: %v", domain, bad, verifyErr)
			}
		}
	}
	for _, unknown := range []Domain{"", "unknown"} {
		if _, err := key.SignForDomain(unknown, []byte("{}")); !errors.Is(err, ErrInvalid) {
			t.Errorf("signed unknown domain: %v", err)
		}
		if !errors.Is(key.VerifyForDomain(unknown, nil, nil), ErrInvalid) ||
			!errors.Is(key.VerifyPairForDomain(unknown, nil, nil), ErrInvalid) {
			t.Error("accepted unknown domain")
		}
	}
}

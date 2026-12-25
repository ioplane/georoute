package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/ioplane/georoute/internal/manifest"
)

func FuzzDifferenceAndMinimalCover(f *testing.F) {
	f.Add([]byte{0, 24, 1, 25}, []byte{0, 26})
	f.Add([]byte{192, 16, 128, 17}, []byte{192, 18})
	f.Add([]byte{10, 8, 10, 24}, []byte{10, 16})

	f.Fuzz(func(t *testing.T, rawSrc, rawCuts []byte) {
		src := decodeFuzzIPv4Prefixes(rawSrc)
		cuts := decodeFuzzIPv4Prefixes(rawCuts)
		if len(src) == 0 {
			return
		}
		out, err := subtractAndVerifyFamily(src, cuts)
		if err != nil {
			return
		}
		for _, p := range out {
			if !p.IsValid() || p != p.Masked() || p.Bits() == 0 {
				t.Fatalf("non-canonical or zero-length output prefix: %v", p)
			}
		}
	})
}

func decodeFuzzIPv4Prefixes(raw []byte) []netip.Prefix {
	const maxItems = 16
	var out []netip.Prefix
	for i := 0; i+1 < len(raw) && len(out) < maxItems; i += 2 {
		addr := netip.AddrFrom4([4]byte{192, 0, 2, raw[i]})
		bits := 24 + int(raw[i+1]%9) // 24..32 within 192.0.2.0/24
		out = append(out, netip.PrefixFrom(addr, bits).Masked())
	}

	return out
}

func FuzzLoadExtras(f *testing.F) {
	f.Add("192.0.2.0/24\n# comment\n198.51.100.0/25\n")
	f.Add("\xef\xbb\xbf203.0.113.0/24 # inline\r\n")
	f.Add("0.0.0.0/0\n")

	f.Fuzz(func(t *testing.T, content string) {
		path := filepath.Join(t.TempDir(), "extras.txt")
		err := os.WriteFile(path, []byte(content), 0o600)
		if err != nil {
			t.Fatal(err)
		}
		got, err := loadExtras(path, extrasFamilyV4)
		if err != nil {
			return
		}
		for _, p := range got {
			if !p.IsValid() || p != p.Masked() || !p.Addr().Is4() || p.Addr().Is4In6() || p.Bits() == 0 {
				t.Fatalf("loadExtras returned invalid v4 prefix: %v", p)
			}
		}
	})
}

func FuzzManifestCanonicalRoundTrip(f *testing.F) {
	f.Add([]byte(`{"b":2,"a":[1,3],"s":"geo"}`))
	f.Add([]byte(`{"nested":{"x":-42,"y":0}}`))

	keyHex := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	f.Fuzz(func(t *testing.T, payload []byte) {
		canon, err := manifest.Canonical(payload)
		if err != nil {
			return
		}
		k, err := manifest.ParseKey(keyHex)
		if err != nil {
			t.Fatal(err)
		}
		defer k.Zero()

		sig, err := k.Sign(canon)
		if err != nil {
			t.Fatalf("Sign failed on canonical JSON: %v", err)
		}
		err = k.Verify(payload, sig)
		if err != nil {
			t.Fatalf("Verify failed on original payload after Canonical succeeded: %v", err)
		}
	})
}

package provenance

import (
	"bytes"
	"net/netip"
	"slices"
	"testing"
)

func FuzzProvenanceMergeAssociative(f *testing.F) {
	f.Add([]byte{10, 24, 0, 0, 20, 25, 1, 0, 128, 26, 0, 3})
	f.Add([]byte{0, 24, 2, 0, 64, 26, 0, 1, 192, 26, 1, 4})

	sources := []Source{
		SourceOperatorOverride,
		SourceIP2Proxy,
		SourceGeofeed,
		SourceBGPRPKI,
		SourceRIR,
		SourceRIPEStat,
		SourceIPInfo,
		SourceIPLocate,
		SourceDBIP,
		SourceIP2Location,
	}
	countries := []string{"UZ", "DE", "RU"}
	policies := []Policy{Policy201, Policy202, Policy203, PolicyBlock, PolicyIgnore}

	f.Fuzz(func(t *testing.T, raw []byte) {
		const (
			stride = 4
			maxObs = 24
		)
		var obs []Observation
		for i := 0; i+stride <= len(raw) && len(obs) < maxObs; i += stride {
			addr := netip.AddrFrom4([4]byte{198, 51, 100, raw[i]})
			bits := 24 + int(raw[i+1]%9) // 24..32 inside 198.51.100.0/24
			pfx := netip.PrefixFrom(addr, bits).Masked()
			src := sources[int(raw[i+2])%len(sources)]
			pol := policies[int(raw[i+3])%len(policies)]
			cc := countries[int(raw[i+3]>>3)%len(countries)]
			if !pol.Routable() && raw[i+3]&0x80 != 0 {
				cc = ""
			}
			obs = append(obs, Observation{
				Prefix:  pfx,
				Source:  src,
				Country: cc,
				Policy:  pol,
			})
		}
		if len(obs) == 0 {
			return
		}

		res1, err := Merge(obs, MergeOptions{TargetCountry: "UZ"})
		if err != nil {
			t.Fatalf("Merge forward failed: %v", err)
		}

		rev := slices.Clone(obs)
		slices.Reverse(rev)
		res2, err := Merge(rev, MergeOptions{TargetCountry: "UZ"})
		if err != nil {
			t.Fatalf("Merge reversed failed: %v", err)
		}

		if !slices.Equal(res1.IPv4, res2.IPv4) {
			t.Fatalf("order-dependent merge: forward=%v reverse=%v", res1.IPv4, res2.IPv4)
		}
		for _, p := range res1.IPv4 {
			if !p.IsValid() || p != p.Masked() || p.Bits() == 0 {
				t.Fatalf("non-canonical output prefix: %v", p)
			}
		}
	})
}

func FuzzParseVRPJSON(f *testing.F) {
	f.Add([]byte(`{"roas":[{"asn":"AS64496","prefix":"192.0.2.0/24","maxLength":24}]}`))
	f.Add([]byte(`{"roas":[{"asn":0,"prefix":"2001:db8::/32","maxLength":48}]}`))

	f.Fuzz(func(t *testing.T, payload []byte) {
		tbl, err := ParseVRPJSON(bytes.NewReader(payload))
		if err != nil {
			return
		}
		for _, p := range tbl.AS0Disavowed() {
			if !p.IsValid() || p != p.Masked() {
				t.Fatalf("invalid AS0 prefix: %v", p)
			}
		}
	})
}

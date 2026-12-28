package gobgp

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/fsio"
)

func exampleConfig(t *testing.T) Config {
	t.Helper()
	t.Setenv("SOURCE_DATE_EPOCH", strconv.FormatInt(time.Date(2026, time.December, 28, 0, 0, 0, 0, time.UTC).Unix(), 10))
	cfg := Config{
		Country: "UZ", TargetMode: ModeRender, Family: FamilyAll, CommunityASN: "64496", LocalPref: "200",
		NextHopV4: "203.0.113.1", NextHopV6: "2001:db8:ffff::1", PolicyNextHops: "202=203.0.113.2", ExcludeFile: filepath.Join(t.TempDir(), "exclude"),
	}
	if err := os.WriteFile(cfg.ExcludeFile, []byte("192.0.2.128/25\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func exampleV2(t *testing.T) *FeedV2 {
	t.Helper()
	groups := map[string][]netip.Prefix{
		"201": feedPrefixes(t, "192.0.2.0/25 192.0.2.128/26 2001:db8:1::/48"),
		"202": feedPrefixes(t, "198.51.100.0/24 2001:db8:2::/48"),
		"203": feedPrefixes(t, "203.0.113.128/25"),
	}
	aggregate := feedPrefixes(t, "192.0.2.0/25 192.0.2.128/26 198.51.100.0/24 203.0.113.128/25 2001:db8:1::/48 2001:db8:2::/48")
	f, err := BuildFeedV2(exampleConfig(t), groups, aggregate, feedPrefixes(t, "192.0.2.192/26"))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestV2PublishedExamples(t *testing.T) {
	f := exampleV2(t)
	raw, err := RenderFeedV2JSON(f)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := RenderFeedV2NDJSON(f)
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "ru"} {
		doc, e := os.ReadFile(filepath.Join("../../docs", lang, "specs/gobgp-feed-schema-v2.md"))
		if e != nil {
			t.Fatal(e)
		}
		_, tail, _ := strings.Cut(string(doc), "```json\n")
		body, _, _ := strings.Cut(tail, "```")
		parsed, e := ParseFeedV2JSON([]byte(body))
		if e != nil {
			t.Fatal(e)
		}
		want, e := RenderFeedV2JSON(parsed)
		if e != nil || !bytes.Equal(raw, want) {
			t.Fatalf("%s JSON %s, want %s: %v", lang, raw, want, e)
		}
		_, tail, _ = strings.Cut(string(doc), "```ndjson\n")
		body, _, _ = strings.Cut(tail, "```")
		if _, e = ParseFeedV2NDJSON([]byte(body)); e != nil || string(stream) != body {
			t.Fatalf("%s stream %s: %v", lang, stream, e)
		}
	}
}

func TestRejectV2JSON(t *testing.T) {
	raw, err := RenderFeedV2JSON(exampleV2(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range [][2]string{
		{`"country"`, `"country":"UZ","country"`},
		{`"country"`, `"Country"`},
		{`"country"`, `"extra":0,"country"`},
		{"UZ", "uz"},
		{"UZ", "\xff"},
		{"00Z", "00.0Z"},
		{`"local_pref":200,`, ""},
		{":200,", ":200.0,"},
		{":200,", ":2e2,"},
		{":200,", ":4294967296,"},
		{`"ipv6":0`, `"ipv6":9007199254740992`},
		{`"ipv6":0`, `"ipv6":null`},
		{`"all"`, `"ipv4"`},
		{"64496:202", "64497:202"},
		{"64496:201", "64496:203"},
		{"access", "cdn"},
		{"203.0.113.2", netip.IPv6Unspecified().String()},
		{"203.0.113.2", netip.IPv6LinkLocalAllNodes().String()},
		{`{"ipv4":"203.0.113.2"}`, "null"},
		{"192.0.2.0/25", "192.0.2.1/25"},
		{"192.0.2.0/25", netip.PrefixFrom(netip.IPv4Unspecified(), 0).String()},
		{"192.0.2.0/25", "2001:db8::/64"},
		{"198.51.100.0/24", "192.0.2.0/24"},
		{"2001:db8:1::/48", netip.PrefixFrom(netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: 192, 13: 0, 14: 2, 15: 0}), 120).String()},
		{"2001:db8:1::/48", "2001:db8:01::/48"},
		{"[]", "null"},
		{"c7d2fc", "000000"},
		{"41eae3", "000000"},
		{`"ipv4":3`, `"ipv4":4`},
		{`"ipv4":1,"ipv6":1`, `"ipv4":2,"ipv6":1`},
	} {
		bad := strings.Replace(string(raw), tc[0], tc[1], 1)
		if bad == string(raw) {
			t.Fatalf("missing %s", tc[0])
		}
		if _, e := ParseFeedV2JSON([]byte(bad)); e == nil {
			t.Errorf("accepted %v", tc)
		}
	}
}

func TestRejectV2Stream(t *testing.T) {
	raw, err := RenderFeedV2NDJSON(exampleV2(t))
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, bad := range []string{
		"", s[:len(s)-1], s + "\n", "\ufeff" + s, " " + s, strings.ReplaceAll(s, "\n", "\r\n"),
		"a\n", "a\nb\nc\n", "{}\n{}\n!\n", "{}\n!\n{}\n", strings.Replace(s, "a0f3df", "123456", 1),
		strings.Replace(s, `"201","202"`, `"202","201"`, 1), strings.Replace(s, `"policy_records":3`, `"policy_records":2`, 1),
		strings.Replace(s, "access", "unknown", 1), strings.Replace(s, "policy\"", "extra\"", 1),
	} {
		if _, e := ParseFeedV2NDJSON([]byte(bad)); e == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestV2RejectsPartitionMismatchInsideExclusions(t *testing.T) {
	cfg := exampleConfig(t)
	groups := map[string][]netip.Prefix{"201": feedPrefixes(t, "192.0.2.0/25")}
	aggregate := feedPrefixes(t, "192.0.2.0/24")
	if feed, err := BuildFeedV2(cfg, groups, aggregate, nil); feed != nil || !errors.Is(err, ErrFeed) {
		t.Fatalf("missing excluded half: feed=%+v, err=%v", feed, err)
	}
}

func TestV2ParsersRejectDefaultRouteAcrossPolicies(t *testing.T) {
	for _, halves := range [][2]netip.Prefix{
		{netip.PrefixFrom(netip.IPv4Unspecified(), 1), netip.PrefixFrom(netip.AddrFrom4([4]byte{128}), 1)},
		{netip.PrefixFrom(netip.IPv6Unspecified(), 1), netip.PrefixFrom(netip.AddrFrom16([16]byte{128}), 1)},
	} {
		f := exampleV2(t)
		f.Policies = f.Policies[:2]
		f.Counts = Totals{Counts: counts(halves[:])}
		var stream bytes.Buffer
		h := header{Attributes: f.Attributes, Record: "header", Policies: []string{"201", "202"}}
		if err := appendRecord(&stream, h); err != nil {
			t.Fatal(err)
		}
		for i, p := range halves {
			g := &f.Policies[i]
			ps := []netip.Prefix{p}
			g.IPv4 = cover.FilterByFamily(ps, FamilyIPv4)
			g.IPv6 = cover.FilterByFamily(ps, FamilyIPv6)
			g.Counts = counts(ps)
			g.SHA256 = fsio.HashSHA256Hex(cover.RenderLines(ps))
			if err := appendRecord(&stream, policyRecord{*g, "policy"}); err != nil {
				t.Fatal(err)
			}
		}
		end := trailer{"trailer", fsio.HashSHA256Hex(stream.String()), f.Counts, len(f.Policies)}
		if err := appendRecord(&stream, end); err != nil {
			t.Fatal(err)
		}
		f.SHA256 = f.digest()
		raw, err := canonical(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = ParseFeedV2JSON(raw); !errors.Is(err, cover.ErrInvalidPrefix) {
			t.Errorf("JSON %v: expected invalid prefix, got %v", halves, err)
		}
		if _, err = ParseFeedV2NDJSON(stream.Bytes()); !errors.Is(err, cover.ErrInvalidPrefix) {
			t.Errorf("NDJSON %v: expected invalid prefix, got %v", halves, err)
		}
	}
}

func TestV2RejectsDefaultRouteBeforeExclusions(t *testing.T) {
	cfg := exampleConfig(t)
	halves := []netip.Prefix{
		netip.PrefixFrom(netip.IPv4Unspecified(), 1),
		netip.PrefixFrom(netip.AddrFrom4([4]byte{128}), 1),
	}
	groups := map[string][]netip.Prefix{"201": halves[:1], "202": halves[1:]}
	if _, err := BuildFeedV2(cfg, groups, halves, nil); !errors.Is(err, cover.ErrInvalidPrefix) {
		t.Fatalf("aggregate default route: %v", err)
	}
}

func TestV2FlagsAndPartition(t *testing.T) {
	cfg := exampleConfig(t)
	for _, value := range []string{"201=", "201=192.0.2.1,", ",", "204=192.0.2.1", "201=192.0.2.1,201=192.0.2.2", "202=" + netip.IPv6Unspecified().String(), "202=2001:db8::1%zone", "203=" + netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: 192, 13: 0, 14: 2, 15: 1}).String()} {
		cfg.PolicyNextHops = value
		if _, _, err := ValidateV2(cfg); err == nil {
			t.Errorf("accepted %s", value)
		}
	}
	cfg.PolicyNextHops = "202=192.0.2.2,202=2001:db8::2"
	cfg.LocalPref = "0"
	ps := feedPrefixes(t, "192.0.2.0/24")
	groups := map[string][]netip.Prefix{"201": ps, "202": nil}
	f, err := BuildFeedV2(cfg, groups, ps, nil)
	if err != nil || f.Policies[1].SHA256 != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("%+v %v", f, err)
	}
	groups["202"] = ps
	if _, err = BuildFeedV2(cfg, groups, ps, nil); err == nil {
		t.Fatal("overlap")
	}
	delete(groups, "202")
	if _, err = BuildFeedV2(cfg, groups, ps, ps); err == nil {
		t.Fatal("blocked")
	}
	groups["201"] = nil
	if _, err = BuildFeedV2(cfg, groups, ps, nil); err == nil {
		t.Fatal("empty")
	}
	cfg.Family, cfg.NextHopV6 = FamilyIPv4, ""
	if _, _, err = ValidateV2(cfg); err == nil {
		t.Fatal("unpublished override")
	}
	cfg.PolicyNextHops = ""
	for _, asn := range []string{"0", strconv.Itoa(1<<16 - 1), "65536", "", "-1"} {
		cfg.CommunityASN = asn
		if _, _, err = ValidateV2(cfg); err == nil {
			t.Errorf("accepted %s", asn)
		}
	}
	cfg.CommunityASN = "64496"
	cfg.LocalPref = ""
	if _, _, err = ValidateV2(cfg); err == nil {
		t.Fatal("missing local pref")
	}
	cfg.TargetMode = ""
	if _, _, err = ValidateV2(cfg); err == nil {
		t.Fatal("missing mode")
	}
}

func TestPolicyChurn(t *testing.T) {
	prev := map[string][]netip.Prefix{"201": feedPrefixes(t, "192.0.2.0/24 2001:db8::/32")}
	next := map[string][]netip.Prefix{"201": feedPrefixes(t, "192.0.2.0/25"), "202": feedPrefixes(t, "198.51.100.0/24 2001:db8::/32")}
	if got := PolicyChurn(prev, next).String(); got != "79228162514264337593543950336" {
		t.Fatal(got)
	}
}

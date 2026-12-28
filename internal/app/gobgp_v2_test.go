package app

import (
	"bytes"
	"errors"
	"flag"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/gobgp"
	"github.com/ioplane/georoute/internal/provenance"
)

func v2Flags(t *testing.T) Flags {
	t.Helper()
	f := breakerFlags(t, TargetGoBGPFeed)
	f.GoBGPSchemaVersion, f.GoBGPCommunityASN, f.GoBGPLocalPref = "2", "64496", "0"
	f.GoBGPFamily, f.GoBGPNextHopV4 = "ipv4", "192.0.2.1"
	f.GoBGPExcludeFile = f.TargetOutput + ".cuts"
	writeBreakerFixture(t, f.GoBGPExcludeFile, "203.0.113.128/25")
	return f
}

func validV2(t *testing.T, format string) string {
	t.Helper()
	return validV2Country(t, format, "RU")
}

func validV2Country(t *testing.T, format, country string) string {
	t.Helper()
	f := v2Flags(t)
	f.Country = country
	f.GoBGPFormat = format
	ps := feedPrefixes(t, "192.0.2.0/24")
	data, err := renderTargetCandidate(&f, &targetCovers{v4: ps, policies: policyCovers{provenance.Policy201: ps}})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestV2PublicationPartition(t *testing.T) {
	f := v2Flags(t)
	for _, tc := range []struct{ name, group string }{
		{"missing", "192.0.2.0/25"},
		{"extra", "192.0.2.0/24 198.51.100.0/24"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := targetCovers{
				v4:       feedPrefixes(t, "192.0.2.0/24"),
				policies: policyCovers{provenance.Policy201: feedPrefixes(t, tc.group)},
			}
			if raw, err := renderV2(&f, &c); raw != "" || !errors.Is(err, gobgp.ErrFeed) {
				t.Fatalf("expected partition rejection, got %q, %v", raw, err)
			}
		})
	}
}

func TestV2IPIntelExtrasCounts(t *testing.T) {
	f := v2Flags(t)
	f.Source = SourceIPIntel
	f.GoBGPFamily, f.GoBGPNextHopV6 = "all", "2001:db8::1"
	f.ExtrasV4File, f.ExtrasV6File = f.TargetOutput+".v4", f.TargetOutput+".v6"
	writeBreakerFixture(t, f.ExtrasV4File, "198.51.100.0/24\n")
	writeBreakerFixture(t, f.ExtrasV6File, "2001:db8::/48\n")
	writeBreakerFixture(t, f.GoBGPExcludeFile, "198.51.100.0/25\n2001:db8::/49\n")
	records := []provenance.Observation{{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Policy: provenance.Policy202}}
	blocks := feedPrefixes(t, "192.0.2.0/25 198.51.100.0/27 2001:db8::/50")
	snap, err := splitIPIntelRecords(records, blocks, nil, &f)
	if err != nil {
		t.Fatal(err)
	}
	if err = runSingleSource(t.Context(), f, discardLogger(), nil, snap); err != nil {
		t.Fatal(err)
	}
	feed, err := gobgp.ParseFeedV2JSON(pairBytes(t, f.TargetOutput))
	if err != nil {
		t.Fatal(err)
	}
	if feed.Counts.Blocked != (gobgp.Counts{IPv4: 2, IPv6: 1}) || feed.Counts.Excluded != (gobgp.Counts{IPv4: 2, IPv6: 1}) {
		t.Fatalf("unexpected counts: %+v", feed.Counts)
	}
}

func TestV2ExtrasRespectFilteredPolicies(t *testing.T) {
	f := v2Flags(t)
	f.Source, f.Multi.GoBGPPolicyFilter = SourceIPIntel, "201"
	f.GoBGPFamily, f.GoBGPNextHopV6 = "all", "2001:db8::1"
	f.ExtrasV4File, f.ExtrasV6File = f.TargetOutput+".v4", f.TargetOutput+".v6"
	writeBreakerFixture(t, f.ExtrasV4File, "198.51.100.0/25\n")
	writeBreakerFixture(t, f.ExtrasV6File, "2001:db8::/48\n")
	records := []provenance.Observation{
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Policy: provenance.Policy201},
		{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Policy: provenance.Policy202},
		{Prefix: netip.MustParsePrefix("2001:db8::/49"), Policy: provenance.Policy202},
	}
	filter, err := parsePolicyFilter(f.Multi.GoBGPPolicyFilter)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := splitIPIntelRecords(records, nil, filter, &f)
	if err != nil {
		t.Fatal(err)
	}
	if err = runSingleSource(t.Context(), f, discardLogger(), nil, snap); err != nil {
		t.Fatal(err)
	}
	feed, err := gobgp.ParseFeedV2JSON(pairBytes(t, f.TargetOutput))
	if err != nil {
		t.Fatal(err)
	}
	if len(feed.Policies) != 1 || feed.Policies[0].Policy != "201" ||
		!slices.Equal(feed.Policies[0].IPv4, feedPrefixes(t, "192.0.2.0/24")) ||
		!slices.Equal(feed.Policies[0].IPv6, feedPrefixes(t, "2001:db8:0:8000::/49")) ||
		feed.Counts.Blocked != (gobgp.Counts{}) {
		t.Fatalf("unexpected filtered feed: %+v", feed)
	}
}

func TestV2ChurnAddFamily(t *testing.T) {
	for _, state := range []string{"complete", "partial"} {
		t.Run(state, func(t *testing.T) {
			f := v2Flags(t)
			f.Breaker.Override = true
			v4 := feedPrefixes(t, "192.0.2.0/24")
			c := targetCovers{v4: v4, policies: policyCovers{provenance.Policy201: v4}}
			if err := runTarget(t.Context(), f, discardLogger(), nil, c); err != nil {
				t.Fatal(err)
			}
			if state == "partial" {
				if err := os.Remove(breakerPath(t, f, "ipv4", "aggregate")); err != nil {
					t.Fatal(err)
				}
			}
			f.GoBGPFamily, f.GoBGPNextHopV6 = "all", "2001:db8::1"
			c.v6 = feedPrefixes(t, "2001:db8::/48")
			c.policies = policyCovers{provenance.Policy201: c.v6, provenance.Policy202: v4}
			var logs bytes.Buffer
			if err := runTarget(t.Context(), f, slog.New(slog.NewJSONHandler(&logs, nil)), nil, c); err != nil {
				t.Fatal(err)
			}
			got := logs.String()
			if state == "partial" {
				if !strings.Contains(got, "policy baselines differ from aggregate") || strings.Contains(got, `"policy_churn":`) {
					t.Fatal(got)
				}
			} else if !strings.Contains(got, `"policy_churn":"256"`) {
				t.Fatal(got)
			}
		})
	}
}

func TestV2Startup(t *testing.T) {
	f := v2Flags(t)
	f.Multi.GoBGPPolicyFilter = "201"
	if err := ValidateStartup(f); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Flags){
		func(x *Flags) { x.GoBGPSchemaVersion = "1" },
		func(x *Flags) { x.GoBGPNextHopV4 = "" },
		func(x *Flags) { x.GoBGPNextHopV6 = "2001:db8::1" },
		func(x *Flags) { x.GoBGPCommunityASN = "65536" },
		func(x *Flags) { x.GoBGPNextHop = "192.0.2.1" },
		func(x *Flags) { x.GoBGPCommunity = "64496:201" },
		func(x *Flags) { x.GoBGPExcludeFile = "" },
		func(x *Flags) { x.GoBGPPolicyNextHops = "202=2001:db8::1" },
		func(x *Flags) { x.Multi.GoBGPPolicyFilter = "block" },
		func(x *Flags) { x.Multi.GoBGPPolicyFilter, x.BGPToolsMerge = "202", true },
		func(x *Flags) { x.Target = TargetFile },
	} {
		bad := f
		change(&bad)
		if err := ValidateStartup(bad); err == nil {
			t.Errorf("accepted invalid flags")
		}
	}
	fs := flag.NewFlagSet("v2", flag.ContinueOnError)
	RegisterFeedFlags(fs, &f)
	if err := fs.Parse([]string{"--gobgp-community-asn=64496"}); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"GEOROUTE_GOBGP_COMMUNITY_ASN": "64497", "GEOROUTE_GOBGP_NEXT_HOP_V4": "192.0.2.1",
		"GEOROUTE_GOBGP_NEXT_HOP_V6": "2001:db8::1", "GEOROUTE_GOBGP_POLICY_NEXT_HOPS": "202=192.0.2.2",
	}
	if err := ApplyEnvLookup(fs, func(name string) (string, bool) { v, ok := env[name]; return v, ok }); err != nil {
		t.Fatal(err)
	}
	if f.GoBGPCommunityASN != "64496" || f.GoBGPNextHopV4 != "192.0.2.1" || f.GoBGPNextHopV6 != "2001:db8::1" || f.GoBGPPolicyNextHops != "202=192.0.2.2" {
		t.Fatal("env binding")
	}
}

func TestV2Offline(t *testing.T) {
	f := signedPairFlags(t)
	f.GoBGPSchemaVersion = "2"
	for format, bad := range map[string]string{"json": firstFeed, "ndjson": ndjsonFeed} {
		f.GoBGPFormat = format
		if err := f.WriteSignedOutput(t.Context(), bad); err != nil {
			t.Fatal(err)
		}
		if err := f.VerifySignedFeed(); err == nil {
			t.Fatal("authenticated invalid feed")
		}
	}
	prev, next := filepath.Join(t.TempDir(), "prev"), filepath.Join(t.TempDir(), "next")
	writeBreakerFixture(t, prev, validV2(t, "json"))
	flags := v2Flags(t)
	flags.GoBGPFormat = "ndjson"
	ps := feedPrefixes(t, "192.0.2.0/24")
	c := targetCovers{v4: ps, policies: policyCovers{provenance.Policy202: ps}}
	raw, err := renderTargetCandidate(&flags, &c)
	if err != nil {
		t.Fatal(err)
	}
	writeBreakerFixture(t, next, raw)
	var diff Flags
	diff.DiffPrev, diff.DiffNext = prev, next
	stdout := captureStdout(t)
	if err = diff.runDiff(t.Context()); err != nil {
		t.Fatal(err)
	}
	got := string(pairBytes(t, stdout.Name()))
	if !strings.Contains(got, `"policy_churn":"256"`) || !strings.Contains(got, `"removed_addr_count":"0"`) {
		t.Fatal(got)
	}
	for _, bad := range []string{"192.0.2.0/24", firstFeed} {
		writeBreakerFixture(t, next, bad)
		if err = diff.runDiff(t.Context()); err == nil {
			t.Fatal("mixed or invalid feed")
		}
	}
}

func TestV2Cycles(t *testing.T) {
	for _, tc := range []struct{ family, moved, stable, count string }{
		{"ipv4", "192.0.2.0/24", "198.51.100.0/24", "256"},
		{"ipv6", "2001:db8:1::/48", "2001:db8:2::/48", "1208925819614629174706176"},
	} {
		t.Run(tc.family, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := v2Flags(t)
				f.Multi.GoBGPPolicyFilter = "201,202"
				f.Breaker.Override = true
				f.ManifestOut, f.KeyFile = f.TargetOutput+".manifest", f.TargetOutput+".key"
				writeBreakerFixture(t, f.KeyFile, strings.Repeat("12", 32))
				if tc.family == "ipv6" {
					f.GoBGPFamily, f.GoBGPNextHopV4, f.GoBGPNextHopV6 = "ipv6", "", "2001:db8::1"
					f.GoBGPFormat = "ndjson"
				}
				moved, stable := feedPrefixes(t, tc.moved), feedPrefixes(t, tc.stable)
				var logs bytes.Buffer
				logger := slog.New(slog.NewJSONHandler(&logs, nil))
				run := func(a, b []netip.Prefix) string {
					t.Helper()
					logs.Reset()
					c := targetCovers{policies: policyCovers{provenance.Policy201: a, provenance.Policy202: b}}
					c.v4, c.v6 = appendCandidates(nil, nil, slices.Concat(moved, stable))
					if err := runTarget(t.Context(), f, logger, nil, c); err != nil {
						t.Fatal(err)
					}
					return logs.String()
				}
				read := func(policy string) *cover.BreakerBaseline {
					t.Helper()
					k := f.breakerThresholds().Key
					k.Family, k.Policy = tc.family, policy
					base, err := cover.ParseBaseline(pairBytes(t, breakerPath(t, f, tc.family, policy)), k)
					if err != nil {
						t.Fatal(err)
					}
					return base
				}
				if got := run(moved, stable); !strings.Contains(got, "cold start") || strings.Contains(got, `"policy_churn":`) {
					t.Fatal(got)
				}
				first := read("201")
				if first.CycleID == "" || read("202").CycleID != first.CycleID || read("aggregate").CycleID != first.CycleID {
					t.Fatal("inconsistent cycle")
				}

				run(moved, stable)
				second := read("201")
				if first.CycleID == second.CycleID || second.CycleID != read("202").CycleID {
					t.Fatal("cycle reused")
				}
				if !first.RecordedAt.Equal(second.RecordedAt) {
					t.Fatal("different timestamps")
				}
				f.Multi.GoBGPPolicyFilter = "202"
				both := slices.Concat(moved, stable)
				if got := run(nil, both); !strings.Contains(got, `"policy_churn":"`+tc.count+`"`) {
					t.Fatal(got)
				}
				if got := run(nil, both); !strings.Contains(got, "mixed cycle_id") || strings.Contains(got, `"policy_churn":`) {
					t.Fatal(got)
				}
				f.VerifyFeed, f.VerifyManifest = f.TargetOutput, f.ManifestOut
				if err := f.VerifySignedFeed(); err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestV2ChurnFamilies(t *testing.T) {
	for _, tc := range []struct{ name, family, prefix, count string }{
		{"ipv4-only", "all", "192.0.2.0/24", "256"},
		{"ipv6-only", "all", "2001:db8::/48", "1208925819614629174706176"},
		{"mixed-cycles", "ipv4", "192.0.2.0/24", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := v2Flags(t)
			f.Breaker.Override = true
			var logs bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&logs, nil))
			run := func(family, prefix string, policy provenance.Policy) {
				t.Helper()
				logs.Reset()
				f.GoBGPFamily, f.GoBGPNextHopV4, f.GoBGPNextHopV6 = family, "192.0.2.1", "2001:db8::1"
				if family == "ipv4" {
					f.GoBGPNextHopV6 = ""
				}
				if family == "ipv6" {
					f.GoBGPNextHopV4 = ""
				}
				ps := feedPrefixes(t, prefix)
				c := targetCovers{policies: policyCovers{policy: ps}}
				c.v4, c.v6 = appendCandidates(nil, nil, ps)
				if err := runTarget(t.Context(), f, logger, nil, c); err != nil {
					t.Fatal(err)
				}
			}
			run(tc.family, tc.prefix, provenance.Policy201)
			if tc.count == "" {
				run("ipv6", "2001:db8::/48", provenance.Policy201)
			}
			run(tc.family, tc.prefix, provenance.Policy202)
			got := logs.String()
			if tc.count == "" {
				if !strings.Contains(got, "mixed cycle_id") || strings.Contains(got, `"policy_churn":`) {
					t.Fatal(got)
				}
			} else if !strings.Contains(got, `"policy_churn":"`+tc.count+`"`) {
				t.Fatal(got)
			}
		})
	}
}

func TestV2ChurnRejectsInactiveFamilyOverlap(t *testing.T) {
	f := v2Flags(t)
	v4 := feedPrefixes(t, "192.0.2.0/24")
	v6 := feedPrefixes(t, "2001:db8::/48")
	c := targetCovers{v4: v4, policies: policyCovers{provenance.Policy201: v4}}
	p := newPolicyComparison(&f, c)
	for _, key := range []breakerSlice{
		{cover.FamilyIPv4, cover.BreakerPolicyAggregate, v4},
		{cover.FamilyIPv4, cover.BreakerPolicy201, v4},
		{cover.FamilyIPv6, cover.BreakerPolicyAggregate, v6},
		{cover.FamilyIPv6, cover.BreakerPolicy201, v6},
		{cover.FamilyIPv6, cover.BreakerPolicy202, v6},
	} {
		p.observe(key, &cover.BreakerBaseline{CycleID: "same", Prefixes: key.prefixes}, nil)
	}
	var logs bytes.Buffer
	p.log(slog.New(slog.NewJSONHandler(&logs, nil)))
	if !strings.Contains(logs.String(), "overlapping policy baselines") || strings.Contains(logs.String(), `"policy_churn":`) {
		t.Fatal(logs.String())
	}
	delete(p.prev, cover.BreakerPolicy202)
	if reason := p.omission(); reason != "" {
		t.Fatal(reason)
	}
	p.aggregate = v4
	if reason := p.omission(); reason != "policy baselines differ from aggregate" {
		t.Fatalf("missing IPv6 aggregate: %q", reason)
	}
}

func TestV2IPIntelRejectsFilteredExtras(t *testing.T) {
	f := ipintelTestFlags(t, []ipintelPrefixItem{
		{Prefix: "192.0.2.0/24", Country: "UZ", Source: testSourceBGP, Policy: "202"},
	}, "")
	f.Target, f.GoBGPSchemaVersion, f.GoBGPCommunityASN = TargetGoBGPFeed, "2", "64496"
	f.GoBGPFamily, f.GoBGPNextHopV4, f.GoBGPLocalPref = "ipv4", testIPIntelNextH, "200"
	f.Multi.GoBGPPolicyFilter = "202"
	f.GoBGPExcludeFile, f.ExtrasV4File = f.TargetOutput+".cuts", f.TargetOutput+".extras"
	writeBreakerFixture(t, f.GoBGPExcludeFile, "203.0.113.0/24\n")
	writeBreakerFixture(t, f.ExtrasV4File, "198.51.100.0/24\n")
	if err := Run(t.Context(), f, "test", discardLogger(), nil); !errors.Is(err, ErrInvalidStartup) {
		t.Errorf("expected rejected extras, got %v", err)
	}
	assertMissing(t, f.TargetOutput)
	c := targetCovers{v4: feedPrefixes(t, "198.51.100.0/24")}
	if _, err := renderV2(&f, &c); !errors.Is(err, gobgp.ErrFeed) {
		t.Fatalf("expected rejected unclassified prefixes, got %v", err)
	}
}

func TestV2IPIntelOverlapBeforeFilter(t *testing.T) {
	f := ipintelTestFlags(t, []ipintelPrefixItem{
		{Prefix: "192.0.2.0/24", Country: "UZ", Source: testSourceBGP, Policy: "201"},
		{Prefix: "192.0.2.128/25", Country: "UZ", Source: testSourceBGP, Policy: "202"},
	}, "")
	f.Target, f.GoBGPSchemaVersion, f.GoBGPCommunityASN = TargetGoBGPFeed, "2", "64496"
	f.GoBGPFamily, f.GoBGPNextHopV4, f.GoBGPLocalPref = "ipv4", testIPIntelNextH, "200"
	f.Multi.GoBGPPolicyFilter = "201"
	f.GoBGPExcludeFile = f.TargetOutput + ".cuts"
	writeBreakerFixture(t, f.GoBGPExcludeFile, "203.0.113.0/24\n")
	if err := Run(t.Context(), f, "test", discardLogger(), nil); !errors.Is(err, cover.ErrNonMinimalCover) {
		t.Fatalf("expected policy overlap, got %v", err)
	}
}

func TestV2IPIntelBlockedOverlap(t *testing.T) {
	f := v2Flags(t)
	records := []provenance.Observation{
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Policy: provenance.Policy201},
		{Prefix: netip.MustParsePrefix("192.0.2.128/25"), Policy: provenance.Policy203},
	}
	filter := map[provenance.Policy]bool{provenance.Policy201: true}
	snap, err := splitIPIntelRecords(records, feedPrefixes(t, "192.0.2.128/25"), filter, &f)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(snap.policies[provenance.Policy201], feedPrefixes(t, "192.0.2.0/25")) {
		t.Fatal(snap.policies)
	}
}

func TestV2EmptyAfterExclusions(t *testing.T) {
	f := v2Flags(t)
	f.Breaker.Override = true
	f.Multi.GoBGPPolicyFilter = "201,202"
	moved := feedPrefixes(t, "192.0.2.0/24")
	stable := feedPrefixes(t, "198.51.100.0/24")
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	c := targetCovers{v4: slices.Concat(moved, stable), policies: policyCovers{provenance.Policy201: moved, provenance.Policy202: stable}}
	if err := runTarget(t.Context(), f, logger, nil, c); err != nil {
		t.Fatal(err)
	}
	logs.Reset()
	writeBreakerFixture(t, f.GoBGPExcludeFile, "192.0.2.0/24\n198.51.100.0/24\n")
	c.policies = policyCovers{provenance.Policy201: stable, provenance.Policy202: moved}
	if err := runTarget(t.Context(), f, logger, nil, c); !errors.Is(err, cover.ErrEmptyCover) {
		t.Fatalf("expected empty cover, got %v", err)
	}
	if strings.Contains(logs.String(), "policy_churn") {
		t.Fatal(logs.String())
	}
}

func TestChurnOmission(t *testing.T) {
	f := v2Flags(t)
	ps := feedPrefixes(t, "192.0.2.0/24")
	c := targetCovers{v4: ps, policies: policyCovers{provenance.Policy201: ps, provenance.Policy202: ps}}
	if _, err := renderTargetCandidate(&f, &c); err == nil {
		t.Fatal("overlap accepted")
	}
	p := newPolicyComparison(&f, c)
	p.cycle = "test"
	p.prev = p.next
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	p.log(logger)
	if !strings.Contains(logs.String(), "overlapping") || strings.Contains(logs.String(), `"policy_churn":`) {
		t.Fatal(logs.String())
	}
	f.Breaker.Enabled = false
	if _, err := evaluateCovers(t.Context(), &f, logger, nil, c); err != nil || !strings.Contains(logs.String(), "disabled") {
		t.Fatal(err)
	}
}

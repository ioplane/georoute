package main

import (
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestMultiSourceEndToEndPipeline(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// 1. RIR assigns 192.0.2.0/24 and 198.51.100.0/24 + AS64496..AS64497 to UZ.
	rirPath := filepath.Join(dir, "delegated-ripencc")
	rirBody := "ripencc|UZ|asn|64496|2|20200101|allocated\n" +
		"ripencc|UZ|ipv4|192.0.2.0|256|20200101|allocated\n" +
		"ripencc|UZ|ipv4|198.51.100.0|256|20200101|allocated\n"
	if err := os.WriteFile(rirPath, []byte(rirBody), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. IPinfo assigns 192.0.2.0/24 to AS64496 (Uztelecom ISP) and 198.51.100.0/24 to AS64497 (VPN).
	ipinfoPath := filepath.Join(dir, "ipinfo.csv")
	ipinfoBody := "network,country,country_code,continent,continent_code,asn,as_name,as_domain\n" +
		"192.0.2.0/24,Uzbekistan,UZ,Asia,AS,AS64496,Uztelecom JSC,uztelecom.uz\n" +
		"198.51.100.0/24,Uzbekistan,UZ,Asia,AS,AS64497,Mullvad VPN,mullvad.example\n"
	if err := os.WriteFile(ipinfoPath, []byte(ipinfoBody), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. RFC 8805 Geofeed carves out 192.0.2.0/26 to DE (higher authority than RIR/IPinfo!).
	geofeedPath := filepath.Join(dir, "geofeed.csv")
	if err := os.WriteFile(geofeedPath, []byte("192.0.2.0/26,DE,DE-HE,Frankfurt,\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. ASN catalog marks AS64497 as vpn; blocklist excludes 192.0.2.192/26.
	catPath := filepath.Join(dir, "asns.json")
	if err := os.WriteFile(catPath, []byte(`[{"asn":64497,"country":"UZ","provider_type":"vpn","org":"Mullvad VPN"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	blockPath := filepath.Join(dir, "blocklist.txt")
	if err := os.WriteFile(blockPath, []byte("192.0.2.192/26\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "rendered.txt")

	var flags cliFlags
	flags.country = "UZ"
	flags.source = sourceMulti
	flags.target = targetFile
	flags.targetMode = targetModeRender
	flags.targetOutput = outPath
	flags.multi.sources = "rir,ipinfo,geofeed"
	flags.multi.sourcesCacheDir = filepath.Join(dir, "cache")
	flags.multi.rirSources = rirPath
	flags.multi.ipinfoURL = ipinfoPath
	flags.multi.geofeedSources = geofeedPath
	flags.multi.asnCatalogSource = catPath
	flags.multi.blocklistSources = blockPath
	flags.multi.excludeProviderTypes = "vpn"
	flags.multi.policyByProvider = true
	flags.multi.gobgpPolicyFilter = "201"
	flags.applyDefaults()

	if err := validateStartup(flags); err != nil {
		t.Fatalf("validateStartup failed: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	if err := run(t.Context(), flags, logger, nil); err != nil {
		t.Fatalf("run multi-source failed: %v", err)
	}

	gotBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var got []netip.Prefix
	for line := range strings.SplitSeq(strings.TrimSpace(string(gotBytes)), "\n") {
		if line != "" {
			got = append(got, netip.MustParsePrefix(line))
		}
	}

	// Expected exact cover:
	// - 192.0.2.0/24 minus geofeed DE (192.0.2.0/26) minus blocklist (192.0.2.192/26)
	//   -> 192.0.2.64/26 and 192.0.2.128/26.
	// - 198.51.100.0/24 is classified as VPN (AS64497) via IPinfo + ASN catalog and
	//   excluded by --exclude-provider-types=vpn even though RIR also allocated it to UZ.
	want := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.64/26"),
		netip.MustParsePrefix("192.0.2.128/26"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("rendered output = %v, want exact %v", got, want)
	}
}

func TestMultiSourceValidationErrors(t *testing.T) {
	t.Parallel()

	badCases := []struct {
		mutate func(*cliFlags)
		name   string
	}{
		{
			name: "multi without sources",
			mutate: func(f *cliFlags) {
				f.source = sourceMulti
			},
		},
		{
			name: "unknown provider",
			mutate: func(f *cliFlags) {
				f.source = "rir,unknown_feed"
			},
		},
		{
			name: "duplicate provider",
			mutate: func(f *cliFlags) {
				f.source = "rir,rir"
			},
		},
		{
			name: "geofeed without geofeed-sources",
			mutate: func(f *cliFlags) {
				f.source = "geofeed"
			},
		},
		{
			name: "mrt without sources or collectors",
			mutate: func(f *cliFlags) {
				f.source = "mrt"
			},
		},
		{
			name: "require-dfz-announced without bgp source",
			mutate: func(f *cliFlags) {
				f.source = "rir"
				f.multi.requireDFZAnnounced = true
			},
		},
		{
			name: "invalid policy filter",
			mutate: func(f *cliFlags) {
				f.source = "rir"
				f.multi.gobgpPolicyFilter = "block"
			},
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var f cliFlags
			f.country = "UZ"
			f.applyDefaults()
			tc.mutate(&f)
			if err := validateStartup(f); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

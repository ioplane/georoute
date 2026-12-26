package app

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

	rirPath := filepath.Join(dir, "delegated-ripencc")
	rirBody := "ripencc|UZ|asn|64496|2|20200101|allocated\n" +
		"ripencc|UZ|ipv4|192.0.2.0|256|20200101|allocated\n" +
		"ripencc|UZ|ipv4|198.51.100.0|256|20200101|allocated\n"
	if err := os.WriteFile(rirPath, []byte(rirBody), 0o600); err != nil {
		t.Fatal(err)
	}

	ipinfoPath := filepath.Join(dir, "ipinfo.csv")
	ipinfoBody := "network,country,country_code,continent,continent_code,asn,as_name,as_domain\n" +
		"192.0.2.0/24,Uzbekistan,UZ,Asia,AS,AS64496,Uztelecom JSC,uztelecom.uz\n" +
		"198.51.100.0/24,Uzbekistan,UZ,Asia,AS,AS64497,Mullvad VPN,mullvad.example\n"
	if err := os.WriteFile(ipinfoPath, []byte(ipinfoBody), 0o600); err != nil {
		t.Fatal(err)
	}

	geofeedPath := filepath.Join(dir, "geofeed.csv")
	if err := os.WriteFile(geofeedPath, []byte("192.0.2.0/26,DE,DE-HE,Frankfurt,\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	catPath := filepath.Join(dir, "asns.json")
	if err := os.WriteFile(catPath, []byte(`[{"asn":64497,"country":"UZ","provider_type":"vpn","org":"Mullvad VPN"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	blockPath := filepath.Join(dir, "blocklist.txt")
	if err := os.WriteFile(blockPath, []byte("192.0.2.192/26\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "rendered.txt")

	var flags Flags
	flags.Country = "UZ"
	flags.Source = SourceMulti
	flags.Target = TargetFile
	flags.TargetMode = TargetModeRender
	flags.TargetOutput = outPath
	flags.Multi.Sources = "rir,ipinfo,geofeed"
	flags.Multi.SourcesCacheDir = filepath.Join(dir, "cache")
	flags.Multi.RIRSources = rirPath
	flags.Multi.IPInfoURL = ipinfoPath
	flags.Multi.GeofeedSources = geofeedPath
	flags.Multi.ASNCatalogSource = catPath
	flags.Multi.BlocklistSources = blockPath
	flags.Multi.ExcludeProviderTypes = "vpn"
	flags.Multi.PolicyByProvider = true
	flags.Multi.GoBGPPolicyFilter = "201"
	flags.ApplyDefaults()

	if err := ValidateStartup(flags); err != nil {
		t.Fatalf("ValidateStartup failed: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	if err := Run(t.Context(), flags, "test", logger, nil); err != nil {
		t.Fatalf("Run multi-source failed: %v", err)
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
		mutate func(*Flags)
		name   string
	}{
		{
			name: "multi without sources",
			mutate: func(f *Flags) {
				f.Source = SourceMulti
			},
		},
		{
			name: "unknown provider",
			mutate: func(f *Flags) {
				f.Source = "rir,unknown_feed"
			},
		},
		{
			name: "duplicate provider",
			mutate: func(f *Flags) {
				f.Source = "rir,rir"
			},
		},
		{
			name: "geofeed without geofeed-sources",
			mutate: func(f *Flags) {
				f.Source = "geofeed"
			},
		},
		{
			name: "mrt without sources or collectors",
			mutate: func(f *Flags) {
				f.Source = "mrt"
			},
		},
		{
			name: "require-dfz-announced without bgp source",
			mutate: func(f *Flags) {
				f.Source = "rir"
				f.Multi.RequireDFZAnnounced = true
			},
		},
		{
			name: "invalid policy filter",
			mutate: func(f *Flags) {
				f.Source = "rir"
				f.Multi.GoBGPPolicyFilter = "block"
			},
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var f Flags
			f.Country = "UZ"
			f.ApplyDefaults()
			tc.mutate(&f)
			if err := ValidateStartup(f); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

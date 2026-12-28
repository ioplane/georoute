package app

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/telemetry"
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

func TestMultiSourceDFZPublication(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	f := Flags{Country: "UZ", Source: SourceMulti, Target: TargetFile, TargetMode: TargetModeRender}
	f.TargetOutput = filepath.Join(dir, "routes")
	f.Multi = MultiSourceFlags{
		Sources:             "rir,mrt",
		SourcesCacheDir:     filepath.Join(dir, "cache"),
		RIRSources:          filepath.Join(dir, "rir"),
		MRTSources:          filepath.Join(dir, "rib"),
		RPKIVRPSource:       filepath.Join(dir, "vrps.json"),
		RequireDFZAnnounced: true,
	}
	f.ApplyDefaults()
	var rib bytes.Buffer
	if err := writeRIB(&rib, 1); err != nil {
		t.Fatal(err)
	}
	const previous = "198.51.100.0/24\n"
	for path, data := range map[string]string{
		f.TargetOutput:        previous,
		f.Multi.RIRSources:    "ripencc|UZ|ipv4|192.0.2.0|256|20200101|allocated\n",
		f.Multi.MRTSources:    rib.String(),
		f.Multi.RPKIVRPSource: `{"roas":[{"asn":64496,"prefix":"192.0.2.0/24","maxLength":25}]}`,
	} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := Run(t.Context(), f, "test", discardLogger(), nil); !errors.Is(err, cover.ErrEmptyCover) {
		t.Fatalf("expected invalid-only DFZ to yield an empty cover, got %v", err)
	}
	before, readErr := os.ReadFile(f.TargetOutput)
	if readErr != nil || string(before) != previous {
		t.Fatalf("previous output changed: %q, %v", before, readErr)
	}

	valid := `{"roas":[{"asn":64511,"prefix":"192.0.2.0/24","maxLength":25}]}`
	if err := os.WriteFile(f.Multi.RPKIVRPSource, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Run(t.Context(), f, "test", discardLogger(), nil); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(f.TargetOutput)
	if err != nil || string(after) != "192.0.2.0/25\n" {
		t.Fatalf("unexpected DFZ output: %q, %v", after, err)
	}
}

func TestProviderResolutionPhases(t *testing.T) {
	t.Parallel()
	selected := []string{"ipintel", "mrt", "iplocate", "bgptools", "ipinfo"}
	enriched := []string{"ipinfo", "iplocate", "ipinfo-asn-api", "bgptools", "mrt", "ipintel"}
	for _, tc := range []struct {
		explicit string
		want     []string
		batch    bool
	}{
		{"", []string{"ipinfo", "iplocate", "bgptools", "mrt", "ipintel"}, false},
		{"AS64496", enriched, false},
		{"", enriched, true},
	} {
		f := Flags{Multi: MultiSourceFlags{IPInfoASNs: tc.explicit, IPInfoBatchASNs: tc.batch}}
		if got := orderProvidersForASNResolution(selected, f); !slices.Equal(got, tc.want) {
			t.Errorf("explicit=%q batch=%t: got %v, want %v", tc.explicit, tc.batch, got, tc.want)
		}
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
		{
			name: "reserved synthetic country OT",
			mutate: func(f *Flags) {
				f.Country = "OT"
			},
		},
		{
			name: "reserved unallocated country ZZ",
			mutate: func(f *Flags) {
				f.Country = "ZZ"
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

func TestPolicyFilterRejectsEmptyItems(t *testing.T) {
	t.Parallel()
	if filter, err := parsePolicyFilter(""); err != nil || filter != nil {
		t.Fatalf("empty filter: got (%v, %v), want (nil, nil)", filter, err)
	}
	for _, source := range []string{SourceIPIntel, SourceMulti} {
		f := Flags{Country: "UZ", Source: source}
		if source == SourceIPIntel {
			f.IPIntelURL = "https://example.invalid"
			f.IPIntelTokenFile = "token"
		} else {
			f.Multi.Sources = "rir"
		}
		f.ApplyDefaults()
		if err := ValidateStartup(f); err != nil {
			t.Fatalf("%s without filter: %v", source, err)
		}
		for _, raw := range []string{",", "201,,202", "201,", ",201", "   ", "201, ,202"} {
			f.Multi.GoBGPPolicyFilter = raw
			if err := ValidateStartup(f); !errors.Is(err, ErrInvalidStartup) {
				t.Errorf("%s filter %q: got %v, want ErrInvalidStartup", source, raw, err)
			}
		}
	}
}

func TestIPIntelASNEndpointDegradationPolicy(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	const tokSecret = "test_ipintel_secret_token_value_123456"
	fs := newFakeIPIntelServer(t, tokSecret, []ipintelPrefixItem{
		{Prefix: "192.0.2.0/24", Country: "UZ", Source: testSourceBGP, Policy: "201"},
	}, nil)
	tokPath := filepath.Join(dir, "token.key")
	if err := os.WriteFile(tokPath, []byte(tokSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	parseCLIFlags := func(outName string, extraArgs ...string) Flags {
		var f Flags
		var showVer bool
		flagSet := flag.NewFlagSet("georoute-test", flag.ContinueOnError)
		RegisterMainFlags(flagSet, &f, &showVer)
		args := append([]string{
			"--country=UZ",
			"--source=multi",
			"--sources=ipintel",
			"--target=file",
			"--mode=render",
			"--target-output=" + filepath.Join(dir, outName),
			"--ipintel-url=" + fs.server.URL,
			"--ipintel-ca-file=" + fs.caFile,
			"--ipintel-token-file=" + tokPath,
		}, extraArgs...)
		if err := flagSet.Parse(args); err != nil {
			t.Fatalf("flagSet.Parse: %v", err)
		}
		f.ApplyDefaults()

		return f
	}

	discardLogger := slog.New(slog.DiscardHandler)

	// 1. Failing /v1/asns must abort fail-closed under both --exclude-provider-types and --policy-by-provider.
	for _, tc := range []struct {
		arg     string
		outFile string
	}{
		{arg: "--exclude-provider-types=vpn", outFile: "strict-excl.txt"},
		{arg: "--policy-by-provider", outFile: "strict-pol.txt"},
	} {
		strictFlags := parseCLIFlags(tc.outFile, tc.arg)
		strictErr := Run(t.Context(), strictFlags, "test", discardLogger, nil)
		if strictErr == nil || !strings.Contains(strictErr.Error(), "fetch ipintel ASNs") {
			t.Fatalf("expected fail-closed /v1/asns error with %s, got: %v", tc.arg, strictErr)
		}
		if _, statErr := os.Stat(strictFlags.TargetOutput); !os.IsNotExist(statErr) {
			t.Fatalf("strict output published despite /v1/asns failure (%s): %v", tc.arg, statErr)
		}
	}

	// 2. Real CLI defaults (--bgptools-auto-country-asns=true) without provider filtering must degrade with metric + warning.
	var logBuf bytes.Buffer
	warnLogger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	reg := prometheus.NewRegistry()
	metrics := telemetry.NewMetrics(reg, "uz")
	optFlags := parseCLIFlags("optional.txt")
	if err := Run(t.Context(), optFlags, "test", warnLogger, metrics); err != nil {
		t.Fatalf("optional /v1/asns failure aborted default CLI run: %v", err)
	}
	if !strings.Contains(logBuf.String(), "/v1/asns enrichment unavailable") {
		t.Fatalf("expected structured warning on /v1/asns failure, got: %s", logBuf.String())
	}
	assertDegradedMetricRecorded(t, reg)

	// 3. HTTP 200 empty /v1/asns catalog must also fail closed when provider classification is required.
	fs.emptyASNs.Store(true)
	emptyCatFlags := parseCLIFlags("empty-cat.txt", "--exclude-provider-types=vpn")
	if err := Run(t.Context(), emptyCatFlags, "test", discardLogger, nil); err == nil {
		t.Fatal("expected fail-closed error on empty /v1/asns catalog with --exclude-provider-types")
	}

	// 4. Parent context cancellation during optional /v1/asns must abort without degraded metric increment.
	fs.emptyASNs.Store(false)
	cancelCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	fs.onASNs.Store(func() { cancel() })
	cancelFlags := parseCLIFlags("canceled-asns.txt")
	if err := Run(cancelCtx, cancelFlags, "test", warnLogger, metrics); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on /v1/asns cancellation, got: %v", err)
	}
	if _, statErr := os.Stat(cancelFlags.TargetOutput); !os.IsNotExist(statErr) {
		t.Fatalf("output published despite context cancellation: %v", statErr)
	}
	assertDegradedMetricRecorded(t, reg)
}

func assertDegradedMetricRecorded(t *testing.T, reg *prometheus.Registry) {
	t.Helper()
	fams, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, fam := range fams {
		if fam.GetName() == "georoute_degraded_sources_total" &&
			len(fam.GetMetric()) == 1 &&
			fam.GetMetric()[0].GetCounter().GetValue() == 1 {
			return
		}
	}
	t.Fatal("expected georoute_degraded_sources_total == 1")
}

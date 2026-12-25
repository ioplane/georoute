package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

// Marker constants used across splice test cases; goconst-friendly.
const (
	beginMarkerTest = "  ! BEGIN-X"
	endMarkerTest   = "  ! END-X"

	prefix10v24  = "10.0.0.0/24"
	prefix10base = "10.0.0.0"

	iosxeRUDefaultPrefixList = "PL-GEOROUTE-RU-V4"
	iosxeRUDefaultRouteMap   = "RM-GEOROUTE-RU-OUT"
	iosxeRUStaticRouteMap    = "RM-GEOROUTE-RU-STATIC"
	iosxeRUStaticRouteName   = "GEOROUTE_RU"
)

func TestApplyDefaults(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		country string
		want    cliFlags
	}{
		{
			name:    "RU defaults match legacy names",
			country: "RU",
			want: cliFlags{
				source:                  sourceRIPE,
				frrConf:                 defaultFRRConf,
				frrReloadMode:           defaultFRRReloadMode,
				vtyshBinary:             defaultVtyshBinary,
				runTimeout:              defaultRunTimeout,
				country:                 "RU",
				routeMap:                "MARK-RU-EXIT",
				nftSetV4:                "ru_v4",
				nftSetV6:                "ru_v6",
				markerPrefix:            "RU-FEED",
				feedURL:                 "https://stat.ripe.net/data/country-resource-list/data.json?resource=RU&v4_format=prefix&sourceapp=ioplane-georoute",
				lockFile:                "/run/georoute-ru.lock",
				cacheFile:               "/var/lib/georoute/feed-ru.json.gz",
				cacheMaxAge:             7 * 24 * time.Hour,
				lastSuccessFile:         "/var/lib/georoute/last-success-ru",
				readyMaxAge:             24 * time.Hour,
				logFormat:               logFormatText,
				logLevel:                defaultLogLevel,
				httpTimeout:             60 * time.Second,
				frrReloadTimeout:        3 * time.Minute,
				nftTimeout:              30 * time.Second,
				iosxeSSHTimeout:         defaultIOSXESSHTimeout,
				retryAttempts:           3,
				retryBaseDelay:          2 * time.Second,
				iosxeSSHPort:            defaultIOSXESSHPort,
				frrReloadScript:         defaultFrrReloadScript,
				nftBinary:               defaultNftBinary,
				target:                  defaultTarget,
				targetMode:              defaultTargetMode,
				targetOutput:            targetOutputStdout,
				gobgpFamily:             gobgpFamilyAll,
				iosxePrefixList:         iosxeRUDefaultPrefixList,
				iosxeRouteMap:           iosxeRUDefaultRouteMap,
				iosxeRouteMapSeq:        defaultRouteMapSeq,
				iosxeRouteMapDenySeq:    defaultDenySeq,
				iosxeVRFLeakRouteMapSeq: defaultVRFLeakRouteMapSeq,
			},
		},
		{
			name:    "UZ derives uz_v4 etc.",
			country: "UZ",
			want: cliFlags{
				source:                  sourceRIPE,
				frrConf:                 defaultFRRConf,
				frrReloadMode:           defaultFRRReloadMode,
				vtyshBinary:             defaultVtyshBinary,
				runTimeout:              defaultRunTimeout,
				country:                 "UZ",
				routeMap:                "MARK-UZ-EXIT",
				nftSetV4:                "uz_v4",
				nftSetV6:                "uz_v6",
				markerPrefix:            "UZ-FEED",
				feedURL:                 "https://stat.ripe.net/data/country-resource-list/data.json?resource=UZ&v4_format=prefix&sourceapp=ioplane-georoute",
				lockFile:                "/run/georoute-uz.lock",
				cacheFile:               "/var/lib/georoute/feed-uz.json.gz",
				cacheMaxAge:             7 * 24 * time.Hour,
				lastSuccessFile:         "/var/lib/georoute/last-success-uz",
				readyMaxAge:             24 * time.Hour,
				logFormat:               logFormatText,
				logLevel:                defaultLogLevel,
				httpTimeout:             60 * time.Second,
				frrReloadTimeout:        3 * time.Minute,
				nftTimeout:              30 * time.Second,
				iosxeSSHTimeout:         defaultIOSXESSHTimeout,
				retryAttempts:           3,
				retryBaseDelay:          2 * time.Second,
				iosxeSSHPort:            defaultIOSXESSHPort,
				frrReloadScript:         defaultFrrReloadScript,
				nftBinary:               defaultNftBinary,
				target:                  defaultTarget,
				targetMode:              defaultTargetMode,
				targetOutput:            targetOutputStdout,
				gobgpFamily:             gobgpFamilyAll,
				iosxePrefixList:         "PL-GEOROUTE-UZ-V4",
				iosxeRouteMap:           "RM-GEOROUTE-UZ-OUT",
				iosxeRouteMapSeq:        defaultRouteMapSeq,
				iosxeRouteMapDenySeq:    defaultDenySeq,
				iosxeVRFLeakRouteMapSeq: defaultVRFLeakRouteMapSeq,
			},
		},
		{
			name:    "lowercase input normalized",
			country: "kz",
			want: cliFlags{
				source:                  sourceRIPE,
				frrConf:                 defaultFRRConf,
				frrReloadMode:           defaultFRRReloadMode,
				vtyshBinary:             defaultVtyshBinary,
				runTimeout:              defaultRunTimeout,
				country:                 "kz",
				routeMap:                "MARK-KZ-EXIT",
				nftSetV4:                "kz_v4",
				nftSetV6:                "kz_v6",
				markerPrefix:            "KZ-FEED",
				feedURL:                 "https://stat.ripe.net/data/country-resource-list/data.json?resource=KZ&v4_format=prefix&sourceapp=ioplane-georoute",
				lockFile:                "/run/georoute-kz.lock",
				cacheFile:               "/var/lib/georoute/feed-kz.json.gz",
				cacheMaxAge:             7 * 24 * time.Hour,
				lastSuccessFile:         "/var/lib/georoute/last-success-kz",
				readyMaxAge:             24 * time.Hour,
				logFormat:               logFormatText,
				logLevel:                defaultLogLevel,
				httpTimeout:             60 * time.Second,
				frrReloadTimeout:        3 * time.Minute,
				nftTimeout:              30 * time.Second,
				iosxeSSHTimeout:         defaultIOSXESSHTimeout,
				retryAttempts:           3,
				retryBaseDelay:          2 * time.Second,
				iosxeSSHPort:            defaultIOSXESSHPort,
				frrReloadScript:         defaultFrrReloadScript,
				nftBinary:               defaultNftBinary,
				target:                  defaultTarget,
				targetMode:              defaultTargetMode,
				targetOutput:            targetOutputStdout,
				gobgpFamily:             gobgpFamilyAll,
				iosxePrefixList:         "PL-GEOROUTE-KZ-V4",
				iosxeRouteMap:           "RM-GEOROUTE-KZ-OUT",
				iosxeRouteMapSeq:        defaultRouteMapSeq,
				iosxeRouteMapDenySeq:    defaultDenySeq,
				iosxeVRFLeakRouteMapSeq: defaultVRFLeakRouteMapSeq,
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := cliFlags{country: c.country}
			f.applyDefaults()
			if f != c.want {
				t.Errorf("got %+v, want %+v", f, c.want)
			}
		})
	}
}

func TestApplyDefaultsIOSXETargetStaticOriginNames(t *testing.T) {
	t.Parallel()
	f := cliFlags{country: "RU", target: targetIOSXE}
	f.applyDefaults()
	if f.iosxeStaticRouteMap != iosxeRUStaticRouteMap {
		t.Fatalf("iosxeStaticRouteMap = %q, want %q", f.iosxeStaticRouteMap, iosxeRUStaticRouteMap)
	}
	if f.iosxeStaticRouteName != iosxeRUStaticRouteName {
		t.Fatalf("iosxeStaticRouteName = %q, want %q", f.iosxeStaticRouteName, iosxeRUStaticRouteName)
	}
}

func TestApplyEnvSystemdFallbackAndCLIOverride(t *testing.T) {
	t.Parallel()
	var (
		showVersion bool
		flags       cliFlags
	)
	fs := flag.NewFlagSet("env-test", flag.ContinueOnError)
	registerMainFlags(fs, &flags, &showVersion)
	err := fs.Parse([]string{"--retry-attempts=5"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	env := map[string]string{
		"GEOROUTE_COUNTRY":        "UZ",
		"GEOROUTE_HTTP_TIMEOUT":   "", // empty optional env var from systemd must be ignored
		"GEOROUTE_FRR_CONF":       "   ",
		"GEOROUTE_RETRY_ATTEMPTS": "2", // explicit CLI flag must win over env
	}
	err = applyEnvLookup(fs, func(k string) (string, bool) {
		v, ok := env[k]

		return v, ok
	})
	if err != nil {
		t.Fatalf("applyEnvLookup: %v", err)
	}
	flags.applyDefaults()
	if flags.country != "UZ" || flags.nftSetV4 != "uz_v4" || flags.frrConf != defaultFRRConf || flags.retryAttempts != 5 {
		t.Fatalf("unexpected resolved flags: country=%q nftSetV4=%q frrConf=%q retryAttempts=%d",
			flags.country, flags.nftSetV4, flags.frrConf, flags.retryAttempts)
	}

	// Non-empty malformed duration must fail closed.
	err = applyEnvLookup(fs, func(k string) (string, bool) {
		if k == "GEOROUTE_HTTP_TIMEOUT" {
			return "not-a-duration", true
		}

		return "", false
	})
	if !errors.Is(err, errInvalidEnv) {
		t.Fatalf("malformed GEOROUTE_HTTP_TIMEOUT got %v, want errInvalidEnv", err)
	}
}

func TestValidateStartupTargetMatrixAndGuards(t *testing.T) {
	t.Parallel()
	base := cliFlags{
		country:          "RU",
		runTimeout:       time.Minute,
		frrReloadTimeout: time.Minute,
		frrReloadMode:    "reload",
	}
	if err := validateStartup(base); err != nil {
		t.Fatalf("valid default startup rejected: %v", err)
	}

	// --target=file with default mode=apply must fail closed at startup.
	fileApply := base
	fileApply.target = targetFile
	if err := validateStartup(fileApply); !errors.Is(err, errUnsupportedTargetMode) {
		t.Fatalf("target=file mode=apply got %v, want errUnsupportedTargetMode", err)
	}
	fileRender := fileApply
	fileRender.targetMode = targetModeRender
	if err := validateStartup(fileRender); err != nil {
		t.Fatalf("target=file mode=render rejected: %v", err)
	}

	// Identical v4 and v6 nft set names must fail closed.
	dupSets := base
	dupSets.nftSetV4 = "shared_set"
	dupSets.nftSetV6 = "shared_set"
	if err := validateStartup(dupSets); !errors.Is(err, errInvalidStartup) {
		t.Fatalf("duplicate nft sets got %v, want errInvalidStartup", err)
	}

	// Negative timeout must fail closed.
	negTimeout := base
	negTimeout.httpTimeout = -time.Second
	if err := validateStartup(negTimeout); !errors.Is(err, errInvalidStartup) {
		t.Fatalf("negative httpTimeout got %v, want errInvalidStartup", err)
	}
}

func TestRIPEEmptyAndDefaultRouteFailClosed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		wantErr error
		name    string
		body    string
	}{
		{
			name:    "empty resources rejected",
			body:    `{"status":"ok","data":{"resources":{"ipv4":[],"ipv6":[]}}}`,
			wantErr: errEmptyFeed,
		},
		{
			name:    "ipv4 default route rejected",
			body:    `{"status":"ok","data":{"resources":{"ipv4":["0.0.0.0/0"],"ipv6":[]}}}`,
			wantErr: errInvalidPrefix,
		},
		{
			name:    "ipv6 default route rejected",
			body:    `{"status":"ok","data":{"resources":{"ipv4":[],"ipv6":["::/0"]}}}`,
			wantErr: errInvalidPrefix,
		},
		{
			name:    "full ipv4 range expanding to /0 rejected",
			body:    `{"status":"ok","data":{"resources":{"ipv4":["0.0.0.0-255.255.255.255"],"ipv6":[]}}}`,
			wantErr: errInvalidPrefix,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, tc.body)
			}))
			t.Cleanup(srv.Close)

			dir := t.TempDir()
			frrPath := filepath.Join(dir, "frr.conf")
			orig := []byte("router bgp 65001\n address-family ipv4 unicast\n  ! BEGIN-RU-FEED-V4\n  network 192.0.2.0/24 route-map MARK-RU-EXIT\n  ! END-RU-FEED-V4\n exit-address-family\n address-family ipv6 unicast\n  ! BEGIN-RU-FEED-V6\n  ! END-RU-FEED-V6\n exit-address-family\nexit\n")
			if err := os.WriteFile(frrPath, orig, 0o600); err != nil {
				t.Fatal(err)
			}
			f := cliFlags{
				country:       "RU",
				feedURL:       srv.URL,
				frrConf:       frrPath,
				cacheFile:     filepath.Join(dir, "cache.json.gz"),
				frrReloadMode: "none",
				reloadOK:      false,
				updateNft:     false,
			}
			f.applyDefaults()
			err := run(t.Context(), f, slogDiscard(), nil)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got %v, want %v", err, tc.wantErr)
			}
			gotFRR, readErr := os.ReadFile(frrPath)
			if readErr != nil || !bytes.Equal(gotFRR, orig) {
				t.Fatalf("frr.conf mutated on rejected RIPE payload")
			}
			if _, statErr := os.Stat(f.cacheFile); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("invalid RIPE payload poisoned cache: %v", statErr)
			}
		})
	}
}

func TestDryRunProducesZeroDiskSideEffects(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, minimalRipeBody)
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	lockPath := filepath.Join(dir, "georoute-ru.lock")
	cachePath := filepath.Join(dir, "feed-ru.json.gz")
	lastSuccessPath := filepath.Join(dir, "last-success-ru")
	missingFRR := filepath.Join(dir, "nonexistent-frr.conf")

	code := runCLI(t.Context(), []string{
		"--dry-run",
		"--country=RU",
		"--feed-url=" + srv.URL,
		"--lock-file=" + lockPath,
		"--cache-file=" + cachePath,
		"--last-success-file=" + lastSuccessPath,
		"--frr-conf=" + missingFRR,
	})
	if code != 0 {
		t.Fatalf("runCLI(--dry-run) = %d, want 0", code)
	}
	for _, p := range []string{lockPath, cachePath, lastSuccessPath, missingFRR} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("--dry-run created side-effect file %s (err=%v)", p, err)
		}
	}
}

func TestMultiCountryConcurrentFRRConfSerialization(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	frrPath := filepath.Join(dir, "frr.conf")
	initial := strings.Join([]string{
		"router bgp 65001",
		" address-family ipv4 unicast",
		"  ! BEGIN-RU-FEED-V4",
		"  ! END-RU-FEED-V4",
		"  ! BEGIN-UZ-FEED-V4",
		"  ! END-UZ-FEED-V4",
		" exit-address-family",
		" address-family ipv6 unicast",
		"  ! BEGIN-RU-FEED-V6",
		"  ! END-RU-FEED-V6",
		"  ! BEGIN-UZ-FEED-V6",
		"  ! END-UZ-FEED-V6",
		" exit-address-family",
		"exit",
		"",
	}, "\n")
	if err := os.WriteFile(frrPath, []byte(initial), 0o640); err != nil {
		t.Fatal(err)
	}

	makeFlags := func(cc string) cliFlags {
		f := cliFlags{
			country:       cc,
			frrConf:       frrPath,
			frrReloadMode: "none",
			reloadOK:      false,
			updateNft:     false,
		}
		f.applyDefaults()

		return f
	}

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Go(func() {
		errs <- runFRR(
			context.Background(),
			makeFlags("RU"),
			slogDiscard(),
			nil,
			[]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
			[]netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48")},
		)
	})
	wg.Go(func() {
		errs <- runFRR(
			context.Background(),
			makeFlags("UZ"),
			slogDiscard(),
			nil,
			[]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
			[]netip.Prefix{netip.MustParsePrefix("2001:db8:2::/48")},
		)
	})
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent runFRR failed: %v", err)
		}
	}

	finalBytes, err := os.ReadFile(frrPath)
	if err != nil {
		t.Fatal(err)
	}
	final := string(finalBytes)
	for _, wantLine := range []string{
		"  network 192.0.2.0/24 route-map MARK-RU-EXIT",
		"  network 198.51.100.0/24 route-map MARK-UZ-EXIT",
		"  network 2001:db8:1::/48 route-map MARK-RU-EXIT",
		"  network 2001:db8:2::/48 route-map MARK-UZ-EXIT",
	} {
		if !strings.Contains(final, wantLine) {
			t.Errorf("concurrent frr.conf lost update %q:\n%s", wantLine, final)
		}
	}
}

func TestMarkers(t *testing.T) {
	t.Parallel()
	f := cliFlags{country: "UZ"}
	f.applyDefaults()
	bV4, eV4, bV6, eV6 := f.markers()
	if bV4 != "  ! BEGIN-UZ-FEED-V4" {
		t.Errorf("beginV4 = %q", bV4)
	}
	if eV4 != "  ! END-UZ-FEED-V4" {
		t.Errorf("endV4 = %q", eV4)
	}
	if bV6 != "  ! BEGIN-UZ-FEED-V6" {
		t.Errorf("beginV6 = %q", bV6)
	}
	if eV6 != "  ! END-UZ-FEED-V6" {
		t.Errorf("endV6 = %q", eV6)
	}
}

func TestSplice(t *testing.T) {
	t.Parallel()
	cases := []struct { //nolint:govet // table-test field order optimized for reader, not packer
		name      string
		cfg       string
		begin     string
		end       string
		body      string
		want      string
		wantErrIs error
	}{
		{
			name:  "empty block insert",
			cfg:   beginMarkerTest + "\n" + endMarkerTest + "\n",
			begin: beginMarkerTest,
			end:   endMarkerTest,
			body:  "  network 192.0.2.0/24 route-map M",
			want:  beginMarkerTest + "\n  network 192.0.2.0/24 route-map M\n" + endMarkerTest + "\n",
		},
		{
			name:  "replace existing block",
			cfg:   beginMarkerTest + "\n  network 198.51.100.0/24 route-map M\n" + endMarkerTest + "\n",
			begin: beginMarkerTest,
			end:   endMarkerTest,
			body:  "  network 192.0.2.0/24 route-map M",
			want:  beginMarkerTest + "\n  network 192.0.2.0/24 route-map M\n" + endMarkerTest + "\n",
		},
		{
			name:  "empty body clears block",
			cfg:   beginMarkerTest + "\n  network 198.51.100.0/24 route-map M\n" + endMarkerTest + "\n",
			begin: beginMarkerTest,
			end:   endMarkerTest,
			body:  "",
			want:  beginMarkerTest + "\n" + endMarkerTest + "\n",
		},
		{
			name:      "missing begin marker",
			cfg:       endMarkerTest + "\n",
			begin:     beginMarkerTest,
			end:       endMarkerTest,
			body:      "",
			wantErrIs: errBeginMissing,
		},
		{
			name:      "missing end marker",
			cfg:       beginMarkerTest + "\n",
			begin:     beginMarkerTest,
			end:       endMarkerTest,
			body:      "",
			wantErrIs: errEndMissing,
		},
		{
			name:      "end before begin",
			cfg:       endMarkerTest + "\n" + beginMarkerTest + "\n",
			begin:     beginMarkerTest,
			end:       endMarkerTest,
			body:      "",
			wantErrIs: errEndMissing,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, err := splice(c.cfg, c.begin, c.end, c.body)
			if c.wantErrIs != nil {
				if err == nil || !errorMatches(err, c.wantErrIs) {
					t.Fatalf("want err %v, got %v", c.wantErrIs, err)
				}

				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != c.want {
				t.Errorf("got %q\nwant %q", got, c.want)
			}
		})
	}
}

func errorMatches(err, target error) bool {
	if err == nil {
		return target == nil
	}

	return strings.Contains(err.Error(), target.Error())
}

func TestAggregate(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "empty",
			in:   nil,
			want: nil,
		},
		{
			name: "single",
			in:   []string{prefix10v24},
			want: []string{prefix10v24},
		},
		{
			name: "two adjacent merge to one",
			in:   []string{"10.0.0.0/25", "10.0.0.128/25"},
			want: []string{prefix10v24},
		},
		{
			name: "overlap dedup",
			in:   []string{prefix10v24, "10.0.0.0/26"},
			want: []string{prefix10v24},
		},
		{
			name: "non-adjacent stays separate",
			in:   []string{prefix10v24, "10.0.2.0/24"},
			want: []string{prefix10v24, "10.0.2.0/24"},
		},
		{
			name: "chain merge — four /26 → one /24",
			in:   []string{"10.0.0.0/26", "10.0.0.64/26", "10.0.0.128/26", "10.0.0.192/26"},
			want: []string{prefix10v24},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			in := parsePrefixes(c.in)
			got := aggregate(in)
			gotStr := prefixStrs(got)
			if !sliceEq(gotStr, c.want) {
				t.Errorf("got %v want %v", gotStr, c.want)
			}
		})
	}
}

func TestRangeToCIDR(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		start string
		end   string
		want  []string
	}{
		{
			name:  "single address",
			start: "192.0.2.4",
			end:   "192.0.2.4",
			want:  []string{"192.0.2.4/32"},
		},
		{
			name:  "perfect /24",
			start: prefix10base,
			end:   "10.0.0.255",
			want:  []string{prefix10v24},
		},
		{
			name:  "ragged range needs multiple prefixes",
			start: prefix10base,
			end:   "10.0.1.10",
			want:  []string{prefix10v24, "10.0.1.0/29", "10.0.1.8/31", "10.0.1.10/32"},
		},
		{
			name:  "reversed range yields nothing",
			start: "10.0.0.255",
			end:   prefix10base,
			want:  nil,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			start, _ := netip.ParseAddr(c.start)
			end, _ := netip.ParseAddr(c.end)
			got := rangeToCIDR(start, end)
			gotStr := prefixStrs(got)
			if !sliceEq(gotStr, c.want) {
				t.Errorf("got %v want %v", gotStr, c.want)
			}
		})
	}
}

func TestRenderNetworks(t *testing.T) {
	t.Parallel()
	in := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")}
	got := renderNetworks(in, "MARK-UZ-EXIT")
	want := "  network 192.0.2.0/24 route-map MARK-UZ-EXIT\n  network 2001:db8::/32 route-map MARK-UZ-EXIT"
	if got != want {
		t.Errorf("got\n%q\nwant\n%q", got, want)
	}
	if empty := renderNetworks(nil, "X"); empty != "" {
		t.Errorf("empty input must yield empty string, got %q", empty)
	}
}

func prefixStrs(ps []netip.Prefix) []string {
	if len(ps) == 0 {
		return nil
	}
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}

	return out
}

func sliceEq(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}

	return true
}

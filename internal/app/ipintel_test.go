package app

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/frr"
	"github.com/ioplane/georoute/internal/gobgp"
	"github.com/ioplane/georoute/internal/ipintel"
)

const (
	testListDefault  = "default"
	testBlocklists   = "default,abuse+v1"
	testSourceBGP    = "bgp_rpki_irr"
	testIPIntelV4    = "198.51.100.0/24"
	testIPIntelV6    = "2001:db8:abcd::/48"
	testIPIntelNextH = "192.0.2.10"
)

type fakeIPIntelServer struct {
	token      atomic.Value
	prefixes   atomic.Value
	blocklists atomic.Value
	onASNs     atomic.Value
	server     *httptest.Server
	caFile     string
	statusCode atomic.Int32
	emptyASNs  atomic.Bool
}

type ipintelPrefixItem struct {
	Prefix  string `json:"prefix"`
	Country string `json:"country"`
	Source  string `json:"source"`
	Policy  string `json:"policy"`
}

//nolint:tagliatelle // External IP intelligence API wire schema uses nextCursor.
type ipintelPrefixPage struct {
	Next  *string             `json:"nextCursor"`
	Items []ipintelPrefixItem `json:"items"`
}

//nolint:tagliatelle // External IP intelligence API wire schema uses nextCursor.
type ipintelBlocklistPage struct {
	Next  *string  `json:"nextCursor"`
	Items []string `json:"items"`
}

func newFakeIPIntelServer(
	t *testing.T,
	token string,
	prefixes []ipintelPrefixItem,
	lists map[string][]string,
) *fakeIPIntelServer {
	t.Helper()
	fs := &fakeIPIntelServer{}
	fs.token.Store(token)
	fs.prefixes.Store(prefixes)
	fs.blocklists.Store(lists)
	fs.statusCode.Store(http.StatusOK)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(fs.serveHTTP))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	fs.server = srv

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, certPEM, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}
	fs.caFile = caFile

	return fs
}

func (fs *fakeIPIntelServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if code := int(fs.statusCode.Load()); code != http.StatusOK {
		w.WriteHeader(code)
		_, _ = io.WriteString(w, http.StatusText(code))

		return
	}
	wantToken, _ := fs.token.Load().(string)
	if r.Header.Get("Authorization") != "Bearer "+wantToken {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"type":"about:blank","title":"Unauthorized","status":401}`)

		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/v1/prefixes":
		items, _ := fs.prefixes.Load().([]ipintelPrefixItem)
		country := r.URL.Query().Get("country")
		filtered := make([]ipintelPrefixItem, 0, len(items))
		for _, item := range items {
			if item.Country == country {
				filtered = append(filtered, item)
			}
		}
		if encErr := json.NewEncoder(w).Encode(ipintelPrefixPage{Items: filtered}); encErr != nil {
			http.Error(w, encErr.Error(), http.StatusInternalServerError)
		}
	case "/v1/blocklists":
		lists, _ := fs.blocklists.Load().(map[string][]string)
		name := r.URL.Query().Get("list")
		items, ok := lists[name]
		if !ok {
			w.WriteHeader(http.StatusNotFound)

			return
		}
		if encErr := json.NewEncoder(w).Encode(ipintelBlocklistPage{Items: items}); encErr != nil {
			http.Error(w, encErr.Error(), http.StatusInternalServerError)
		}
	case "/v1/asns":
		if fn, ok := fs.onASNs.Load().(func()); ok && fn != nil {
			fn()
		}
		if fs.emptyASNs.Load() {
			_, _ = io.WriteString(w, `{"items":[],"nextCursor":null}`)

			return
		}
		w.WriteHeader(http.StatusNotFound)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func writeTokenFile(t *testing.T, dir, value string) string {
	t.Helper()
	path := filepath.Join(dir, "ipintel.token")
	if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	return path
}

func TestValidateStartupSourceAndCountry(t *testing.T) {
	t.Parallel()
	base := Flags{
		Source:           SourceRIPE,
		Country:          "UZ",
		RunTimeout:       time.Minute,
		FRRReloadTimeout: time.Minute,
		FRRReloadMode:    frr.ReloadModeNone,
	}
	if err := ValidateStartup(base); err != nil {
		t.Fatalf("valid ripe flags rejected: %v", err)
	}

	for _, src := range []string{SourceRIPE, SourceIPIntel} {
		f := base
		f.Source = src
		f.Country = "\u017fu"
		if src == SourceIPIntel {
			f.IPIntelURL = "https://example.invalid"
			f.IPIntelTokenFile = "/tmp/tok"
		}
		if err := ValidateStartup(f); !errors.Is(err, ErrInvalidCountry) {
			t.Fatalf("source=%s unicode country got %v, want ErrInvalidCountry", src, err)
		}
	}

	badRIPE := base
	badRIPE.IPIntelURL = "https://example.invalid"
	if err := ValidateStartup(badRIPE); !errors.Is(err, ErrInvalidIPIntel) {
		t.Fatalf("ripe with --ipintel-url got %v, want ErrInvalidIPIntel", err)
	}

	badSrc := base
	badSrc.Source = "bogus"
	if err := ValidateStartup(badSrc); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("invalid source got %v, want ErrInvalidSource", err)
	}
}

func TestRunIPIntelRejectsEmptyV4ForFileTarget(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	srv := newFakeIPIntelServer(t, "tok1", []ipintelPrefixItem{
		{Prefix: testIPIntelV6, Country: "UZ", Source: testSourceBGP, Policy: "201"},
	}, nil)
	tokFile := writeTokenFile(t, dir, "tok1")
	f := Flags{
		Source:           SourceIPIntel,
		Country:          "UZ",
		IPIntelURL:       srv.server.URL,
		IPIntelTokenFile: tokFile,
		IPIntelCAFile:    srv.caFile,
		Target:           TargetFile,
		TargetMode:       TargetModeRender,
		TargetOutput:     filepath.Join(dir, "out.txt"),
	}
	seedBGPTools(t, &f)
	f.ApplyDefaults()
	if err := Run(t.Context(), f, "test", discardLogger(), nil); !errors.Is(err, cover.ErrEmptyCover) {
		t.Fatalf("v4-only target with empty v4 got %v, want cover.ErrEmptyCover", err)
	}
	assertMissing(t, f.TargetOutput)
	assertMissing(t, f.BGPToolsOutput)

	f.BGPToolsMerge = true
	if err := Run(t.Context(), f, "test", discardLogger(), nil); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{f.TargetOutput: "203.0.113.0/24\n", f.BGPToolsOutput: "203.0.113.0/24"} {
		if data, err := os.ReadFile(path); err != nil || string(data) != want {
			t.Fatalf("%s = %q, want %q, err=%v", path, data, want, err)
		}
	}
}

func TestIPIntelEndToEndGoBGPFeedAndDryRunFRR(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	prefixes := []ipintelPrefixItem{
		{Prefix: testIPIntelV4, Country: "UZ", Source: testSourceBGP, Policy: "201"},
		{Prefix: testIPIntelV6, Country: "UZ", Source: testSourceBGP, Policy: "201"},
	}
	lists := map[string][]string{
		testListDefault: {"198.51.100.128/25"},
		"abuse+v1":      {testIPIntelV6},
	}
	srv := newFakeIPIntelServer(t, "secret-token-1", prefixes, lists)
	tokFile := writeTokenFile(t, dir, "secret-token-1")
	excludeFile := filepath.Join(dir, "exclude.txt")
	if err := os.WriteFile(excludeFile, []byte("203.0.113.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "manifest.key")
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("12", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	feedOut := filepath.Join(dir, "feed.json")
	manifestOut := filepath.Join(dir, "manifest.json")

	f := Flags{
		ManifestOut:       manifestOut,
		KeyFile:           keyFile,
		Source:            SourceIPIntel,
		IPIntelURL:        srv.server.URL,
		IPIntelTokenFile:  tokFile,
		IPIntelCAFile:     srv.caFile,
		IPIntelBlocklists: testBlocklists,
		Country:           "UZ",
		Target:            TargetGoBGPFeed,
		TargetMode:        TargetModeRender,
		TargetOutput:      feedOut,
		GoBGPCommunity:    "65000:100",
		GoBGPLocalPref:    "200",
		GoBGPNextHop:      testIPIntelNextH,
		GoBGPExcludeFile:  excludeFile,
		RunTimeout:        time.Minute,
		FRRReloadTimeout:  time.Minute,
		FRRReloadMode:     frr.ReloadModeNone,
	}
	f.ApplyDefaults()
	if err := ValidateStartup(f); err != nil {
		t.Fatalf("ValidateStartup: %v", err)
	}
	if err := Run(t.Context(), f, "test", discardLogger(), nil); err != nil {
		t.Fatalf("Run gobgp-feed: %v", err)
	}

	raw, err := os.ReadFile(feedOut)
	if err != nil {
		t.Fatal(err)
	}
	var decoded gobgp.Feed
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.IPv4) != 1 || decoded.IPv4[0] != netip.MustParsePrefix("198.51.100.0/25") {
		t.Fatalf("unexpected ipv4 cover: %v", decoded.IPv4)
	}
	if len(decoded.IPv6) != 0 {
		t.Fatalf("expected full v6 exclusion, got: %v", decoded.IPv6)
	}
	if _, err := os.Stat(manifestOut); err != nil {
		t.Fatalf("manifest missing: %v", err)
	}

	srv.token.Store("secret-token-2")
	if err := os.WriteFile(tokFile, []byte("secret-token-2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	frrFlags := Flags{
		Source:            SourceIPIntel,
		IPIntelURL:        srv.server.URL,
		IPIntelTokenFile:  tokFile,
		IPIntelCAFile:     srv.caFile,
		IPIntelBlocklists: testBlocklists,
		Country:           "UZ",
		Target:            TargetFRR,
		TargetMode:        TargetModeApply,
		DryRun:            true,
		RunTimeout:        time.Minute,
		FRRReloadTimeout:  time.Minute,
		FRRReloadMode:     frr.ReloadModeNone,
	}
	frrFlags.ApplyDefaults()
	if err := Run(t.Context(), frrFlags, "test", discardLogger(), nil); err != nil {
		t.Fatalf("Run dry-run FRR after token rotation: %v", err)
	}
}

func TestIPIntelFailClosedCases(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	tokFile := writeTokenFile(t, dir, "tok")
	extrasFile := filepath.Join(dir, "extras-v4.txt")
	if err := os.WriteFile(extrasFile, []byte("192.0.2.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	frrConf := filepath.Join(dir, "frr.conf")
	origFRR := []byte("router bgp 65000\n address-family ipv4 unicast\n  ! BEGIN-UZ-FEED-V4\n  ! END-UZ-FEED-V4\n exit-address-family\n")
	if err := os.WriteFile(frrConf, origFRR, 0o600); err != nil {
		t.Fatal(err)
	}

	baseFlags := func(url, caFile string) Flags {
		f := Flags{
			Source:           SourceIPIntel,
			IPIntelURL:       url,
			IPIntelTokenFile: tokFile,
			IPIntelCAFile:    caFile,
			Country:          "UZ",
			FRRConf:          frrConf,
			UpdateNft:        false,
			ReloadOK:         false,
			Target:           TargetFRR,
			TargetMode:       TargetModeApply,
			RunTimeout:       time.Minute,
			FRRReloadTimeout: time.Minute,
			FRRReloadMode:    frr.ReloadModeNone,
		}
		f.ApplyDefaults()

		return f
	}

	srv := newFakeIPIntelServer(t, "tok", []ipintelPrefixItem{}, map[string][]string{testListDefault: {"198.51.100.0/25"}})
	f := baseFlags(srv.server.URL, srv.caFile)
	f.ExtrasV4File = extrasFile
	if err := Run(t.Context(), f, "test", discardLogger(), nil); !errors.Is(err, cover.ErrEmptyCover) {
		t.Fatalf("empty prefixes got %v, want cover.ErrEmptyCover", err)
	}

	srv.prefixes.Store([]ipintelPrefixItem{{Prefix: testIPIntelV4, Country: "UZ", Source: testSourceBGP, Policy: "201"}})
	srv.blocklists.Store(map[string][]string{testListDefault: {}})
	f = baseFlags(srv.server.URL, srv.caFile)
	f.IPIntelBlocklists = testListDefault
	if err := Run(t.Context(), f, "test", discardLogger(), nil); !errors.Is(err, ipintel.ErrEmptyBlocklist) {
		t.Fatalf("empty blocklist got %v, want ipintel.ErrEmptyBlocklist", err)
	}

	for _, zero := range []string{"0.0.0.0/0", "::/0"} {
		srv.prefixes.Store([]ipintelPrefixItem{{Prefix: zero, Country: "UZ", Source: testSourceBGP, Policy: "201"}})
		f = baseFlags(srv.server.URL, srv.caFile)
		if err := Run(t.Context(), f, "test", discardLogger(), nil); !errors.Is(err, cover.ErrInvalidPrefix) {
			t.Fatalf("default route %s got %v, want cover.ErrInvalidPrefix", zero, err)
		}
	}

	srv.prefixes.Store([]ipintelPrefixItem{{Prefix: testIPIntelV4, Country: "UZ", Source: testSourceBGP, Policy: "201"}})
	for _, code := range []int32{http.StatusUnauthorized, http.StatusInternalServerError} {
		srv.statusCode.Store(code)
		f = baseFlags(srv.server.URL, srv.caFile)
		if err := Run(t.Context(), f, "test", discardLogger(), nil); err == nil {
			t.Fatalf("expected error on HTTP %d", code)
		}
		gotFRR, readErr := os.ReadFile(frrConf)
		if readErr != nil || !bytes.Equal(gotFRR, origFRR) {
			t.Fatalf("frr.conf modified on HTTP %d", code)
		}
	}

	zeroExtras := filepath.Join(dir, "extras-zero.txt")
	if err := os.WriteFile(zeroExtras, []byte("0.0.0.0/0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv.statusCode.Store(http.StatusOK)
	f = baseFlags(srv.server.URL, srv.caFile)
	f.ExtrasV4File = zeroExtras
	if err := Run(t.Context(), f, "test", discardLogger(), nil); err == nil || !strings.Contains(err.Error(), "default route") {
		t.Fatalf("zero extra got %v, want default route error", err)
	}
}

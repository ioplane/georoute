package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testReloadNone   = "none"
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
	server     *httptest.Server
	caFile     string
	statusCode atomic.Int32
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

func newFakeIPIntelServer(t *testing.T, token string, prefixes []ipintelPrefixItem, lists map[string][]string) *fakeIPIntelServer {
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
	err := os.WriteFile(caFile, certPEM, 0o600)
	if err != nil {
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
		encErr := json.NewEncoder(w).Encode(ipintelPrefixPage{Items: filtered})
		if encErr != nil {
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
		encErr := json.NewEncoder(w).Encode(ipintelBlocklistPage{Items: items})
		if encErr != nil {
			http.Error(w, encErr.Error(), http.StatusInternalServerError)
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func writeTokenFile(t *testing.T, dir, value string) string {
	t.Helper()
	path := filepath.Join(dir, "ipintel.token")
	err := os.WriteFile(path, []byte(value+"\n"), 0o600)
	if err != nil {
		t.Fatalf("write token file: %v", err)
	}
	return path
}

func testLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

func TestValidateStartupSourceAndCountry(t *testing.T) {
	base := cliFlags{
		source:           sourceRIPE,
		country:          "UZ",
		runTimeout:       time.Minute,
		frrReloadTimeout: time.Minute,
		frrReloadMode:    testReloadNone,
	}
	err := validateStartup(base)
	if err != nil {
		t.Fatalf("valid ripe flags rejected: %v", err)
	}

	// Unicode long-s 'ſ' uppercases to 'S'; must be rejected BEFORE uppercasing.
	for _, src := range []string{sourceRIPE, sourceIPIntel} {
		f := base
		f.source = src
		f.country = "\u017fu"
		if src == sourceIPIntel {
			f.ipintelURL = "https://example.invalid"
			f.ipintelTokenFile = "/tmp/tok"
		}
		err = validateStartup(f)
		if !errors.Is(err, errInvalidCountry) {
			t.Fatalf("source=%s unicode country got %v, want errInvalidCountry", src, err)
		}
	}

	badRIPE := base
	badRIPE.ipintelURL = "https://example.invalid"
	err = validateStartup(badRIPE)
	if !errors.Is(err, errInvalidIPIntel) {
		t.Fatalf("ripe with --ipintel-url got %v, want errInvalidIPIntel", err)
	}

	badSrc := base
	badSrc.source = "bogus"
	err = validateStartup(badSrc)
	if !errors.Is(err, errInvalidSource) {
		t.Fatalf("invalid source got %v, want errInvalidSource", err)
	}

	for _, lists := range []string{"", testListDefault, testBlocklists, "a.b-c_1"} {
		_, err = parseBlocklistNames(lists)
		if err != nil {
			t.Fatalf("valid blocklists %q rejected: %v", lists, err)
		}
	}
	for _, lists := range []string{",default", "default,", "default,default", "bad name", "-lead"} {
		_, err = parseBlocklistNames(lists)
		if !errors.Is(err, errInvalidIPIntel) {
			t.Fatalf("invalid blocklists %q got %v, want errInvalidIPIntel", lists, err)
		}
	}
}

func TestLoadCertPoolRejectsTrailingGarbageAndSymlink(t *testing.T) {
	dir := t.TempDir()
	srv := newFakeIPIntelServer(t, "tok1", nil, nil)
	data, err := os.ReadFile(srv.caFile)
	if err != nil {
		t.Fatalf("read ca: %v", err)
	}
	_, err = loadCertPool(srv.caFile)
	if err != nil {
		t.Fatalf("valid ca rejected: %v", err)
	}

	garbagePath := filepath.Join(dir, "garbage.pem")
	garbage := make([]byte, 0, len(data)+len("trailing-garbage"))
	garbage = append(garbage, data...)
	garbage = append(garbage, "trailing-garbage"...)
	err = os.WriteFile(garbagePath, garbage, 0o600)
	if err != nil {
		t.Fatalf("write garbage.pem: %v", err)
	}
	_, err = loadCertPool(garbagePath)
	if !errors.Is(err, errInvalidCAFile) {
		t.Fatalf("trailing garbage got %v, want errInvalidCAFile", err)
	}

	linkPath := filepath.Join(dir, "link.pem")
	err = os.Symlink(srv.caFile, linkPath)
	if err != nil {
		t.Fatalf("symlink: %v", err)
	}
	_, err = loadCertPool(linkPath)
	if !errors.Is(err, errInvalidCAFile) {
		t.Fatalf("symlink got %v, want errInvalidCAFile", err)
	}

	leadingPath := filepath.Join(dir, "leading.pem")
	leading := append([]byte("leading-garbage\n"), data...)
	err = os.WriteFile(leadingPath, leading, 0o600)
	if err != nil {
		t.Fatalf("write leading.pem: %v", err)
	}
	_, err = loadCertPool(leadingPath)
	if !errors.Is(err, errInvalidCAFile) {
		t.Fatalf("leading garbage got %v, want errInvalidCAFile", err)
	}

	emptyPath := filepath.Join(dir, "empty.pem")
	err = os.WriteFile(emptyPath, []byte("  \n\t\n"), 0o600)
	if err != nil {
		t.Fatalf("write empty.pem: %v", err)
	}
	_, err = loadCertPool(emptyPath)
	if !errors.Is(err, errInvalidCAFile) {
		t.Fatalf("empty PEM got %v, want errInvalidCAFile", err)
	}

	keyPath := filepath.Join(dir, "key.pem")
	err = os.WriteFile(keyPath, []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), 0o600)
	if err != nil {
		t.Fatalf("write key.pem: %v", err)
	}
	_, err = loadCertPool(keyPath)
	if !errors.Is(err, errInvalidCAFile) {
		t.Fatalf("non-certificate PEM got %v, want errInvalidCAFile", err)
	}

	bigPath := filepath.Join(dir, "big.pem")
	err = os.WriteFile(bigPath, bytes.Repeat([]byte(" "), maxCAFileBytes+1), 0o600)
	if err != nil {
		t.Fatalf("write big.pem: %v", err)
	}
	_, err = loadCertPool(bigPath)
	if !errors.Is(err, errInvalidCAFile) {
		t.Fatalf("oversized PEM got %v, want errInvalidCAFile", err)
	}
}

func TestSubtractRejectsHalfSpaceMergeToDefaultRoute(t *testing.T) {
	v4 := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/1"),
		netip.MustParsePrefix("128.0.0.0/1"),
	}
	_, err := subtractAndVerifyFamily(v4, nil)
	if !errors.Is(err, errInvalidPrefix) {
		t.Fatalf("merged /0 got %v, want errInvalidPrefix", err)
	}
}

func TestRunIPIntelRejectsEmptyV4ForFileTarget(t *testing.T) {
	dir := t.TempDir()
	srv := newFakeIPIntelServer(t, "tok1", []ipintelPrefixItem{
		{Prefix: testIPIntelV6, Country: "UZ", Source: testSourceBGP, Policy: "201"},
	}, nil)
	tokFile := writeTokenFile(t, dir, "tok1")
	f := cliFlags{
		source:           sourceIPIntel,
		country:          "UZ",
		ipintelURL:       srv.server.URL,
		ipintelTokenFile: tokFile,
		ipintelCAFile:    srv.caFile,
		target:           targetFile,
		targetMode:       targetModeRender,
		targetOutput:     filepath.Join(dir, "out.txt"),
	}
	f.applyDefaults()
	logger := slog.New(slog.DiscardHandler)
	err := run(t.Context(), f, logger, nil)
	if !errors.Is(err, errEmptyFeed) {
		t.Fatalf("v4-only target with empty v4 got %v, want errEmptyFeed", err)
	}
}

func TestIPIntelEndToEndGoBGPFeedAndDryRunFRR(t *testing.T) {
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
	err := os.WriteFile(excludeFile, []byte("203.0.113.0/24\n"), 0o600)
	if err != nil {
		t.Fatalf("write exclude: %v", err)
	}
	keyFile := filepath.Join(dir, "manifest.key")
	err = os.WriteFile(keyFile, []byte(strings.Repeat("12", 32)+"\n"), 0o600)
	if err != nil {
		t.Fatalf("write manifest key: %v", err)
	}
	feedOut := filepath.Join(dir, "feed.json")
	manifestOut := filepath.Join(dir, "manifest.json")

	f := cliFlags{ //nolint:modernize // embedded artifactFlags assigned below for clarity
		source:            sourceIPIntel,
		ipintelURL:        srv.server.URL,
		ipintelTokenFile:  tokFile,
		ipintelCAFile:     srv.caFile,
		ipintelBlocklists: testBlocklists,
		country:           "UZ",
		target:            targetGoBGPFeed,
		targetMode:        targetModeRender,
		targetOutput:      feedOut,
		gobgpCommunity:    "65000:100",
		gobgpLocalPref:    "200",
		gobgpNextHop:      testIPIntelNextH,
		gobgpExcludeFile:  excludeFile,
		runTimeout:        time.Minute,
		frrReloadTimeout:  time.Minute,
		frrReloadMode:     testReloadNone,
	}
	f.manifestOut = manifestOut
	f.keyFile = keyFile
	f.applyDefaults()
	err = validateStartup(f)
	if err != nil {
		t.Fatalf("validateStartup: %v", err)
	}
	err = run(context.Background(), f, testLogger(), nil)
	if err != nil {
		t.Fatalf("run gobgp-feed: %v", err)
	}

	raw, err := os.ReadFile(feedOut)
	if err != nil {
		t.Fatalf("read feedOut: %v", err)
	}
	var decoded goBGPFeed
	err = json.Unmarshal(raw, &decoded)
	if err != nil {
		t.Fatalf("decode feed: %v", err)
	}
	if len(decoded.IPv4) != 1 || decoded.IPv4[0] != netip.MustParsePrefix("198.51.100.0/25") {
		t.Fatalf("unexpected ipv4 cover: %v", decoded.IPv4)
	}
	if len(decoded.IPv6) != 0 {
		t.Fatalf("expected full v6 exclusion, got: %v", decoded.IPv6)
	}
	_, err = os.Stat(manifestOut)
	if err != nil {
		t.Fatalf("manifest missing: %v", err)
	}

	// Token rotation across two run() calls + dry-run FRR mode.
	srv.token.Store("secret-token-2")
	err = os.WriteFile(tokFile, []byte("secret-token-2\n"), 0o600)
	if err != nil {
		t.Fatalf("rotate token file: %v", err)
	}
	frrFlags := cliFlags{
		source:            sourceIPIntel,
		ipintelURL:        srv.server.URL,
		ipintelTokenFile:  tokFile,
		ipintelCAFile:     srv.caFile,
		ipintelBlocklists: testBlocklists,
		country:           "UZ",
		target:            targetFRR,
		targetMode:        targetModeApply,
		dryRun:            true,
		runTimeout:        time.Minute,
		frrReloadTimeout:  time.Minute,
		frrReloadMode:     testReloadNone,
	}
	frrFlags.applyDefaults()
	err = run(context.Background(), frrFlags, testLogger(), nil)
	if err != nil {
		t.Fatalf("run dry-run FRR after token rotation: %v", err)
	}
}

func TestSubtractAndVerifyFamilyBoundaries(t *testing.T) {
	v4Src := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/1"),
		netip.MustParsePrefix("255.255.255.255/32"),
		netip.MustParsePrefix(testIPIntelV4),
	}
	v4Blocks := []netip.Prefix{
		netip.MustParsePrefix("198.51.100.128/25"),
	}
	v4Out, err := subtractAndVerifyFamily(v4Src, v4Blocks)
	if err != nil {
		t.Fatalf("v4 subtract: %v", err)
	}
	wantV4 := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/1"),
		netip.MustParsePrefix("198.51.100.0/25"),
		netip.MustParsePrefix("255.255.255.255/32"),
	}
	if len(v4Out) != len(wantV4) {
		t.Fatalf("v4 got %v, want %v", v4Out, wantV4)
	}
	for i := range wantV4 {
		if v4Out[i] != wantV4[i] {
			t.Fatalf("v4[%d] got %s, want %s", i, v4Out[i], wantV4[i])
		}
	}

	v6Src := []netip.Prefix{
		netip.MustParsePrefix("::/1"),
		netip.MustParsePrefix("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"),
	}
	v6Out, err := subtractAndVerifyFamily(v6Src, nil)
	if err != nil {
		t.Fatalf("v6 subtract: %v", err)
	}
	if len(v6Out) != 2 || v6Out[0] != v6Src[0] || v6Out[1] != v6Src[1] {
		t.Fatalf("v6 got %v, want %v", v6Out, v6Src)
	}

	// Full single-family exclusion returns empty without error.
	empty, err := subtractAndVerifyFamily(v6Src, v6Src)
	if err != nil || len(empty) != 0 {
		t.Fatalf("full exclusion got (%v, %v), want (empty, nil)", empty, err)
	}
}

func TestIPIntelFailClosedCases(t *testing.T) {
	dir := t.TempDir()
	tokFile := writeTokenFile(t, dir, "tok")
	extrasFile := filepath.Join(dir, "extras-v4.txt")
	err := os.WriteFile(extrasFile, []byte("192.0.2.0/24\n"), 0o600)
	if err != nil {
		t.Fatalf("write extras: %v", err)
	}

	frrConf := filepath.Join(dir, "frr.conf")
	origFRR := []byte("router bgp 65000\n address-family ipv4 unicast\n  ! BEGIN-UZ-FEED-V4\n  ! END-UZ-FEED-V4\n exit-address-family\n")
	err = os.WriteFile(frrConf, origFRR, 0o600)
	if err != nil {
		t.Fatalf("write frr.conf: %v", err)
	}

	baseFlags := func(url, caFile string) cliFlags {
		f := cliFlags{
			source:           sourceIPIntel,
			ipintelURL:       url,
			ipintelTokenFile: tokFile,
			ipintelCAFile:    caFile,
			country:          "UZ",
			frrConf:          frrConf,
			updateNft:        false,
			reloadOK:         false,
			target:           targetFRR,
			targetMode:       targetModeApply,
			runTimeout:       time.Minute,
			frrReloadTimeout: time.Minute,
			frrReloadMode:    testReloadNone,
		}
		f.applyDefaults()
		return f
	}

	// 1. Empty FetchPrefixes even with non-empty extras must fail closed.
	srv := newFakeIPIntelServer(t, "tok", []ipintelPrefixItem{}, map[string][]string{testListDefault: {"198.51.100.0/25"}})
	f := baseFlags(srv.server.URL, srv.caFile)
	f.extrasV4File = extrasFile
	err = run(context.Background(), f, testLogger(), nil)
	if !errors.Is(err, errEmptyFeed) {
		t.Fatalf("empty prefixes got %v, want errEmptyFeed", err)
	}

	// 2. Empty FetchBlocklists must fail closed.
	srv.prefixes.Store([]ipintelPrefixItem{{Prefix: testIPIntelV4, Country: "UZ", Source: testSourceBGP, Policy: "201"}})
	srv.blocklists.Store(map[string][]string{testListDefault: {}})
	f = baseFlags(srv.server.URL, srv.caFile)
	f.ipintelBlocklists = testListDefault
	err = run(context.Background(), f, testLogger(), nil)
	if !errors.Is(err, errEmptyBlocklist) {
		t.Fatalf("empty blocklist got %v, want errEmptyBlocklist", err)
	}

	// 3. Default route 0.0.0.0/0 and ::/0 rejected.
	for _, zero := range []string{"0.0.0.0/0", "::/0"} {
		srv.prefixes.Store([]ipintelPrefixItem{{Prefix: zero, Country: "UZ", Source: testSourceBGP, Policy: "201"}})
		f = baseFlags(srv.server.URL, srv.caFile)
		err = run(context.Background(), f, testLogger(), nil)
		if !errors.Is(err, errInvalidPrefix) {
			t.Fatalf("default route %s got %v, want errInvalidPrefix", zero, err)
		}
	}

	// 4. HTTP 401 and 500 preserve existing frr.conf byte-for-byte.
	srv.prefixes.Store([]ipintelPrefixItem{{Prefix: testIPIntelV4, Country: "UZ", Source: testSourceBGP, Policy: "201"}})
	for _, code := range []int32{http.StatusUnauthorized, http.StatusInternalServerError} {
		srv.statusCode.Store(code)
		f = baseFlags(srv.server.URL, srv.caFile)
		err = run(context.Background(), f, testLogger(), nil)
		if err == nil {
			t.Fatalf("expected error on HTTP %d", code)
		}
		gotFRR, readErr := os.ReadFile(frrConf)
		if readErr != nil {
			t.Fatalf("read frr.conf: %v", readErr)
		}
		if !bytes.Equal(gotFRR, origFRR) {
			t.Fatalf("frr.conf modified on HTTP %d", code)
		}
	}

	// 5. Reject /0 in extras file.
	zeroExtras := filepath.Join(dir, "extras-zero.txt")
	err = os.WriteFile(zeroExtras, []byte("0.0.0.0/0\n"), 0o600)
	if err != nil {
		t.Fatalf("write zero extras: %v", err)
	}
	srv.statusCode.Store(http.StatusOK)
	f = baseFlags(srv.server.URL, srv.caFile)
	f.extrasV4File = zeroExtras
	err = run(context.Background(), f, testLogger(), nil)
	if err == nil || !strings.Contains(err.Error(), "default route") {
		t.Fatalf("zero extra got %v, want default route error", err)
	}
}

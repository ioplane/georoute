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
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/frr"
	"github.com/ioplane/georoute/internal/gobgp"
	"github.com/ioplane/georoute/internal/ipintel"
	"github.com/ioplane/georoute/internal/provenance"
	"github.com/ioplane/georoute/internal/providers"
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
	asns       atomic.Value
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
	ASN     uint32 `json:"asn,omitempty"`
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
		if body, ok := fs.asns.Load().(string); ok {
			if _, err := io.WriteString(w, body); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}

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

func ipintelTestFlags(t *testing.T, items []ipintelPrefixItem, catalog string) Flags {
	t.Helper()
	dir := t.TempDir()
	srv := newFakeIPIntelServer(t, "tok", items, nil)
	srv.asns.Store(`{"items":[` + catalog + `],"nextCursor":null}`)
	f := Flags{
		Country:          "UZ",
		Source:           SourceIPIntel,
		IPIntelURL:       srv.server.URL,
		IPIntelCAFile:    srv.caFile,
		IPIntelTokenFile: writeTokenFile(t, dir, "tok"),
		Target:           TargetFile,
		TargetMode:       TargetModeRender,
		TargetOutput:     filepath.Join(dir, "out.txt"),
	}
	f.ApplyDefaults()

	return f
}

func TestIPIntelRejectsUnconfirmedRecords(t *testing.T) {
	t.Parallel()
	const isp = `{"asn":64496,"org":"Example ISP"}`
	for _, tc := range []struct {
		name    string
		source  string
		policy  string
		catalog string
		asn     uint32
	}{
		{"override", "operator_override", "201", isp, 64496},
		{"proxy", "ip2location_proxy", "203", isp, 64496},
		{"missing", testSourceBGP, "201", isp, 0},
		{"unmatched", testSourceBGP, "202", isp, 64497},
		{"unclassified", testSourceBGP, "203", isp + `,{"asn":64497,"org":"Example Ltd"}`, 64497},
		{"conflict", testSourceBGP, "201", isp + `,{"asn":64496,"org":"Example VPN"}`, 64496},
		{"unattributed block", "ip2location_proxy", "block", isp, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := ipintelTestFlags(t, []ipintelPrefixItem{
				{Prefix: testIPIntelV4, Country: "UZ", Source: testSourceBGP, Policy: "201", ASN: 64496},
				{Prefix: "192.0.2.0/24", Country: "UZ", Source: tc.source, Policy: tc.policy, ASN: tc.asn},
			}, tc.catalog)
			for _, sources := range []string{"", "ipintel"} {
				f.Multi.Sources = sources
				for _, byProvider := range []bool{true, false} {
					f.Multi.PolicyByProvider = byProvider
					f.Multi.ExcludeProviderTypes = ""
					if !byProvider {
						f.Multi.ExcludeProviderTypes = "vpn"
					}
					if err := Run(t.Context(), f, "test", discardLogger(), nil); err == nil {
						t.Fatalf("accepted invalid record with sources=%q, policy-by-provider=%t", sources, byProvider)
					}
					if _, err := os.Stat(f.TargetOutput); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("unexpected output after failure: %v", err)
					}
				}
			}
		})
	}
}

func TestIPIntelRejectsCatalogConflict(t *testing.T) {
	t.Parallel()
	f := ipintelTestFlags(t, []ipintelPrefixItem{
		{Prefix: testIPIntelV4, Country: "UZ", Source: testSourceBGP, Policy: "201", ASN: 64496},
	}, `{"asn":64496,"org":"Example ISP"}`)
	f.Multi.Sources = "ipintel"
	f.Multi.PolicyByProvider = true
	f.Multi.ASNCatalogSource = filepath.Join(t.TempDir(), "catalog.json")
	if err := os.WriteFile(f.Multi.ASNCatalogSource, []byte(`[{"asn":64496,"provider_type":"vpn"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	assertProviderConflict(t, f, "64496")
}

func assertProviderConflict(t *testing.T, f Flags, asn string) {
	t.Helper()
	assertFormatErrorWithoutOutput(t, f, "conflicting provider for ASN "+asn)
}

func assertFormatErrorWithoutOutput(t *testing.T, f Flags, want string) {
	t.Helper()
	err := Run(t.Context(), f, "test", discardLogger(), nil)
	if !errors.Is(err, providers.ErrFormat) || !strings.Contains(err.Error(), want) {
		t.Errorf("expected ErrFormat containing %q, got %v", want, err)
	}
	if _, statErr := os.Stat(f.TargetOutput); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("unexpected output after format error: %v", statErr)
	}
}

func TestIPIntelRejectsCatalogOnlyConflictWithMRT(t *testing.T) {
	t.Parallel()
	var rib bytes.Buffer
	if err := writeRIB(&rib, 1); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "rib.mrt")
	if err := os.WriteFile(path, rib.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	const catalog = `{"asn":64497,"org":"Example ISP"},{"asn":64511,"org":"Example ISP"}`
	for _, flag := range []string{"exclude-provider-types", "policy-by-provider"} {
		t.Run(flag, func(t *testing.T) {
			t.Parallel()
			f := ipintelTestFlags(t, []ipintelPrefixItem{
				{Prefix: testIPIntelV4, Country: "UZ", Source: testSourceBGP, Policy: "201", ASN: 64497},
			}, catalog)
			f.Multi.Sources = "ipintel,mrt"
			f.Multi.MRTSources = path
			f.Multi.ASNCatalogSource = writeConflictCSV(t, "64511,UZ,vpn,Example VPN\n")
			if flag == "policy-by-provider" {
				f.Multi.PolicyByProvider = true
			} else {
				f.Multi.ExcludeProviderTypes = "vpn"
			}
			assertProviderConflict(t, f, "64511")
		})
	}
}

func TestLocalASNConflictBeforeRouting(t *testing.T) {
	t.Parallel()
	for _, sources := range []string{"geofeed,mrt", "geofeed"} {
		t.Run(strings.ReplaceAll(sources, ",", "_"), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			f := Flags{
				Country:      "UZ",
				Source:       SourceMulti,
				Target:       TargetFile,
				TargetMode:   TargetModeRender,
				TargetOutput: filepath.Join(dir, "out.txt"),
			}
			f.ApplyDefaults()
			f.Multi.Sources = sources
			f.Multi.ExcludeProviderTypes = "vpn"
			f.Multi.GeofeedSources = writeConflictCSV(t, "192.0.2.0/24,UZ,,,\n")
			f.Multi.ASNCatalogSource = writeConflictCSV(t, "64496,UZ,vpn,Example VPN\n64496,UZ,isp,Example ISP\n")
			// Opening the missing RIB would mask the catalog conflict.
			f.Multi.MRTSources = filepath.Join(dir, "missing.mrt")
			assertProviderConflict(t, f, "64496")
		})
	}
}

func TestIPIntelConflictOrder(t *testing.T) {
	t.Parallel()
	const (
		isp = "198.51.100.0,198.51.100.127,64496,Example ISP\n"
		vpn = "198.51.100.128,198.51.100.255,64496,Example VPN\n"
	)
	for _, tc := range []struct {
		name    string
		sources string
		rows    string
	}{
		{"isp-first", "dbip,ipintel", isp + vpn},
		{"vpn-first", "dbip,ipintel", vpn + isp},
		{"ipinfo-iplocate-ipintel", "ipinfo,iplocate,ipintel", ""},
		{"ipinfo-ipintel-iplocate", "ipinfo,ipintel,iplocate", ""},
		{"iplocate-ipinfo-ipintel", "iplocate,ipinfo,ipintel", ""},
		{"iplocate-ipintel-ipinfo", "iplocate,ipintel,ipinfo", ""},
		{"ipintel-ipinfo-iplocate", "ipintel,ipinfo,iplocate", ""},
		{"ipintel-iplocate-ipinfo", "ipintel,iplocate,ipinfo", ""},
	} {
		for _, flag := range []string{"exclude-provider-types", "policy-by-provider"} {
			t.Run(tc.name+"/"+flag, func(t *testing.T) {
				t.Parallel()
				f := ipintelTestFlags(t, []ipintelPrefixItem{
					{Prefix: testIPIntelV4, Country: "UZ", Source: testSourceBGP, Policy: "201", ASN: 64496},
				}, `{"asn":64496,"org":"Example ISP"}`)
				f.Multi.Sources = tc.sources
				if flag == "policy-by-provider" {
					f.Multi.PolicyByProvider = true
				} else {
					f.Multi.ExcludeProviderTypes = "vpn"
				}
				if tc.rows != "" {
					f.Multi.DBIPASNURL = writeConflictCSV(t, tc.rows)
					f.Multi.DBIPCountryURL = writeConflictCSV(t, "198.51.100.0,198.51.100.255,UZ\n")
				} else {
					configureIPInfoConflict(t, &f.Multi)
				}
				assertProviderConflict(t, f, "64496")
			})
		}
	}
}

func writeConflictCSV(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "feed.csv")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func configureIPInfoConflict(t *testing.T, mf *MultiSourceFlags) {
	t.Helper()
	mf.IPLocateCountryURL = writeConflictCSV(t, "198.51.100.0/24,AS,UZ\n")
	mf.IPLocateASNURL = writeConflictCSV(t, "198.51.100.0/24,64496,UZ,Example ISP,Example ISP\n"+
		"203.0.113.0/24,64498,UZ,Example ISP,Example ISP\n")
	mf.IPInfoURL = writeConflictCSV(t, "network,country_code,asn,as_name\n"+
		"192.0.2.0/24,UZ,AS64497,Example ISP\n203.0.113.0/24,DE,AS64498,Example ISP\n"+
		"2001:db8::/48,DE,AS64500,Example ISP\n2001:db8:1::/48,,AS64501,Example ISP\n")
	mf.IPInfoASNs = "AS64498,AS64499"
	want := []string{"AS64496", "AS64497", "AS64498", "AS64499", "AS64500", "AS64501"}
	const response = `{"AS64496":{"name":"Example VPN"},"AS64497":{"country":"UZ","type":"isp"},
		"AS64498":{"country":"UZ","type":"isp"},"AS64499":{"country":"UZ","type":"isp"},
		"AS64500":{"country":"DE","type":"isp"},"AS64501":{"type":"isp"}}`
	configureIPInfoBatch(t, mf, want, response)
}

func configureIPInfoBatch(t *testing.T, mf *MultiSourceFlags, want []string, response string) {
	t.Helper()
	mf.IPInfoTokenFile = writeTokenFile(t, t.TempDir(), "tok")
	mf.IPInfoBatchASNs = true
	mf.AllowInsecureLoopback = true

	var calls atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var got []string
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode batch: %v", err)

			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/batch" || !slices.Equal(got, want) {
			t.Errorf("got %s %s %v, want POST /batch %v", r.Method, r.URL.Path, got, want)
		}
		if _, err := io.WriteString(w, response); err != nil {
			t.Errorf("write batch: %v", err)
		}
	}))
	t.Cleanup(func() {
		api.Close()
		if n := calls.Load(); n != 1 {
			t.Errorf("got %d IPinfo requests, want 1", n)
		}
	})
	mf.IPInfoAPIURL = api.URL
}

func TestIPInfoBatchWithoutASNMetadata(t *testing.T) {
	t.Parallel()
	const (
		response = `{"AS64496":{"name":"Example VPN"},"AS64497":{"type":"isp"}}`
		csv      = "network,country_code,asn,as_name\n192.0.2.0/24,,AS64496,\n198.51.100.0/24,UZ,AS64497,Example ISP\n"
		jsonl    = `{"network":"192.0.2.0/24","country_code":"","asn":"AS64496","as_name":""}` + "\n" +
			`{"network":"198.51.100.0/24","country_code":"UZ","asn":"AS64497","as_name":"Example ISP"}`
	)
	for name, body := range map[string]string{"feed.csv": csv, "feed.jsonl": jsonl} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := ipintelTestFlags(t, []ipintelPrefixItem{
				{Prefix: "192.0.2.0/24", Country: "UZ", Source: testSourceBGP, Policy: "201", ASN: 64496},
			}, `{"asn":64496,"org":"Example ISP"}`)
			f.Multi.Sources = "ipinfo,ipintel"
			f.Multi.ExcludeProviderTypes = "vpn"
			f.Multi.IPInfoURL = filepath.Join(t.TempDir(), name)
			if err := os.WriteFile(f.Multi.IPInfoURL, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			configureIPInfoBatch(t, &f.Multi, []string{"AS64496", "AS64497"}, response)
			assertProviderConflict(t, f, "64496")
		})
	}
}

func TestObservationProviderConflict(t *testing.T) {
	t.Parallel()
	snap := providers.NewSnapshot()
	snap.RecordASNInfo(64496, providers.ASNMeta{Provider: provenance.ProviderVPN})
	snap.Observations = []provenance.Observation{{OriginASN: 64496, Provider: provenance.ProviderISP}}
	var f Flags
	if err := validateProviderCatalog(f, snap); err != nil {
		t.Fatal(err)
	}
	f.Multi.PolicyByProvider = true
	if err := validateProviderCatalog(f, snap); !errors.Is(err, providers.ErrFormat) {
		t.Fatalf("expected observation conflict, got %v", err)
	}
}

func TestIPInfoASNPrefixPolicy(t *testing.T) {
	t.Parallel()
	const (
		vpn     = `{"asn":"AS64496","name":"Example VPN","prefixes":[{"netblock":"192.0.2.0/24","country":"UZ","name":"Example Ltd"}]}`
		isp     = `{"asn":"AS64496","name":"Example ISP","prefixes":[{"netblock":"192.0.2.0/24","country":"UZ","name":"Example VPN"}]}`
		unnamed = `{"prefixes":[{"netblock":"192.0.2.0/24","country":"UZ","name":"Example Ltd"}]}`
		ispOnly = `{"prefixes":[{"netblock":"192.0.2.0/24","country":"UZ","name":"Example ISP"}]}`
		wrongAS = `{"asn":"AS64497","prefixes":[{"netblock":"192.0.2.0/24","country":"UZ","name":"Example ISP"}]}`
		csvVPN  = "192.0.2.0/24,,AS64496,Example VPN\n"
	)
	for _, tc := range []struct {
		name       string
		details    string
		csvRow     string
		exclude    string
		want       string
		byProvider bool
	}{
		{"unfiltered", vpn, "", "", "192.0.2.0/24\n198.51.100.0/24", false},
		{"exclude-provider-types", vpn, "", "vpn", testIPIntelV4, false},
		{"policy-by-provider", vpn, "", "", testIPIntelV4, true},
		{"explicit-conflict", isp, "", "vpn", "", false},
		{"catalog-exclude-provider-types", unnamed, csvVPN, "vpn", testIPIntelV4, false},
		{"catalog-policy-by-provider", unnamed, csvVPN, "", testIPIntelV4, true},
		{"prefix-conflict-exclude-provider-types", ispOnly, csvVPN, "vpn", "", false},
		{"prefix-conflict-policy-by-provider", ispOnly, csvVPN, "", "", true},
		{"asn-mismatch-exclude-provider-types", wrongAS, csvVPN, "vpn", "", false},
		{"asn-mismatch-policy-by-provider", wrongAS, csvVPN, "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := Flags{
				Country:      "UZ",
				Source:       SourceMulti,
				Target:       TargetFile,
				TargetMode:   TargetModeRender,
				TargetOutput: filepath.Join(t.TempDir(), "out.txt"),
			}
			f.ApplyDefaults()
			f.Multi.Sources = "ipinfo"
			f.Multi.IPInfoURL = writeConflictCSV(t, "network,country_code,asn,as_name\n"+tc.csvRow+"198.51.100.0/24,UZ,AS64497,Example ISP\n")
			if tc.csvRow == "" {
				f.Multi.IPInfoASNs = "AS64496"
			}
			f.Multi.ExcludeProviderTypes = tc.exclude
			f.Multi.PolicyByProvider = tc.byProvider
			response := `{"AS64496":` + tc.details + `,"AS64497":{"type":"isp"}}`
			configureIPInfoBatch(t, &f.Multi, []string{"AS64496", "AS64497"}, response)
			if tc.details == wrongAS {
				assertFormatErrorWithoutOutput(t, f, "ipinfo ASN does not match AS64496")

				return
			}
			if tc.want == "" {
				assertProviderConflict(t, f, "64496")

				return
			}
			if err := Run(t.Context(), f, "test", discardLogger(), nil); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(f.TargetOutput)
			if err != nil || strings.TrimSpace(string(got)) != tc.want {
				t.Fatalf("got routes %q, %v, want %q", got, err, tc.want)
			}
		})
	}
}

func TestIPInfoExplicitASNBeforeBGPTools(t *testing.T) {
	t.Parallel()
	f := ipintelTestFlags(t, []ipintelPrefixItem{
		{Prefix: testIPIntelV4, Country: "UZ", Source: testSourceBGP, Policy: "201", ASN: 64497},
	}, `{"asn":64497,"org":"Example ISP"}`)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/AS64496/json" {
			t.Errorf("unexpected IPinfo request: %s %s", r.Method, r.URL.Path)
		}
		if _, err := io.WriteString(w, `{"asn":"AS64496","country":"UZ","type":"hosting"}`); err != nil {
			t.Errorf("write ASN: %v", err)
		}
	}))
	t.Cleanup(api.Close)
	f.Multi.Sources = "ipinfo,bgptools,ipintel"
	f.Multi.IPInfoASNs = "AS64496"
	f.Multi.IPInfoBatchASNs = true
	f.Multi.IPInfoTokenFile = writeTokenFile(t, t.TempDir(), "tok")
	f.Multi.IPInfoAPIURL = api.URL
	f.Multi.AllowInsecureLoopback = true
	f.Multi.BGPToolsAutoCountryASNs = true
	f.Multi.PolicyByProvider = true
	f.Multi.GoBGPPolicyFilter = "202"
	f.BGPToolsAgent = "test test@example.org"
	f.BGPToolsCache = t.TempDir()
	seedBGPFiles(t, f.BGPToolsCache, map[string]string{
		"asns.csv":    "asn,name,class\nAS64496,Example Hosting,Hosting\n",
		"table.jsonl": `{"CIDR":"192.0.2.0/24","ASN":64496}`,
	})
	if err := Run(t.Context(), f, "test", discardLogger(), nil); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(f.TargetOutput)
	if err != nil || strings.TrimSpace(string(got)) != "192.0.2.0/24" {
		t.Fatalf("expected only the enriched BGP route, got %q, %v", got, err)
	}
}

func TestIPIntelExcludedProviderOnly(t *testing.T) {
	t.Parallel()
	const v4, v6 = "192.0.2.0/24", "2001:db8::/32"
	f := ipintelTestFlags(t, []ipintelPrefixItem{
		{Prefix: v4, Country: "UZ", Source: testSourceBGP, Policy: "201", ASN: 64496},
		{Prefix: v6, Country: "UZ", Source: testSourceBGP, Policy: "201", ASN: 64496},
	}, `{"asn":64496,"org":"Example VPN"}`)
	f.Multi.Sources = providerIPIntel
	f.Multi.ExcludeProviderTypes = "vpn"
	c := newMultiCycle(f, &providers.Fetcher{}, discardLogger(), nil)
	got := make(capturedCovers)
	c.output.emit = got.add
	if err := c.run(t.Context(), []string{providerIPIntel}, "test"); err != nil {
		t.Fatal(err)
	}
	assertCovers(t, got, c.dropped, provenance.MergeResult{
		BlockedV4: []netip.Prefix{netip.MustParsePrefix(v4)},
		BlockedV6: []netip.Prefix{netip.MustParsePrefix(v6)},
	})
}

func TestIPIntelProviderPolicy(t *testing.T) {
	t.Parallel()
	const catalog = `{"asn":64496,"org":"Example Hosting"},{"asn":64497,"org":"Example VPN"}`
	for _, sources := range []string{"", "ipintel"} {
		t.Run("sources="+sources, func(t *testing.T) {
			t.Parallel()
			f := ipintelTestFlags(t, []ipintelPrefixItem{
				{Prefix: testIPIntelV4, Country: "UZ", Source: testSourceBGP, Policy: "203", ASN: 64496},
				{Prefix: "198.51.100.0/25", Country: "UZ", Source: "ipinfo", Policy: "202", ASN: 64497},
				{Prefix: "198.51.100.128/26", Country: "UZ", Source: "rfc8805_geofeed", Policy: "ignore"},
			}, catalog)
			f.Multi.Sources = sources
			f.Multi.PolicyByProvider = true
			f.Multi.GoBGPPolicyFilter = "202"
			err := Run(t.Context(), f, "test", discardLogger(), nil)
			if sources == "" {
				if !errors.Is(err, ErrInvalidStartup) {
					t.Fatalf("single-source provider policy: %v", err)
				}
				assertMissing(t, f.TargetOutput)

				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(f.TargetOutput)
			if err != nil || strings.TrimSpace(string(got)) != "198.51.100.128/25" {
				t.Fatalf("provider policy returned %q, %v", got, err)
			}
		})
	}
}

func TestIPIntelFormatErrorsDiscardPartialResults(t *testing.T) {
	t.Parallel()
	valid := ipintel.PrefixRecord{Prefix: netip.MustParsePrefix(testIPIntelV4), Source: testSourceBGP, Policy: "201"}
	for _, bad := range []ipintel.PrefixRecord{
		{Source: "invalid", Policy: "201"},
		{Source: testSourceBGP, Policy: "invalid"},
		{Source: "operator_override", Policy: "ignore"},
		{Source: "ip2location_proxy", Policy: "202"},
	} {
		got, err := ipintelObservations(Flags{}, []ipintel.PrefixRecord{valid, bad}, nil, nil)
		if !errors.Is(err, providers.ErrFormat) || got != nil {
			t.Fatalf("invalid metadata %+v returned %v, %v", bad, got, err)
		}
	}
	f := Flags{Multi: MultiSourceFlags{ExcludeProviderTypes: "invalid"}}
	got, err := ipintelObservations(f, []ipintel.PrefixRecord{valid}, nil, nil)
	if !errors.Is(err, ErrMultiSource) || got != nil {
		t.Fatalf("invalid filter returned %v, %v", got, err)
	}
	for _, tc := range []struct {
		want error
		bad  provenance.Observation
	}{
		{providers.ErrFormat, provenance.Observation{Prefix: valid.Prefix, Policy: "invalid"}},
		{cover.ErrInvalidPrefix, provenance.Observation{Policy: provenance.Policy201}},
		{cover.ErrInvalidPrefix, provenance.Observation{Policy: provenance.Policy202}},
		{cover.ErrInvalidPrefix, provenance.Observation{Policy: provenance.PolicyBlock}},
	} {
		snap, splitErr := splitIPIntelRecords([]provenance.Observation{
			{Prefix: valid.Prefix, Policy: provenance.Policy201},
			tc.bad,
		}, nil, map[provenance.Policy]bool{provenance.Policy201: true}, true)
		if !errors.Is(splitErr, tc.want) || snap.v4 != nil || snap.v6 != nil ||
			snap.blocksV4 != nil || snap.blocksV6 != nil {
			t.Fatalf("invalid observation returned %+v, %v", snap, splitErr)
		}
	}
}

func TestIPIntelIndependentPolicyCovers(t *testing.T) {
	t.Parallel()
	f := Flags{Source: SourceIPIntel, Target: TargetGoBGPFeed}
	f.Breaker.Enabled = false
	var records []provenance.Observation
	for policy, prefixes := range map[provenance.Policy]string{
		provenance.Policy201: "192.0.2.0/24 2001:db8::/48 198.51.100.0/25 198.51.100.128/25",
		provenance.Policy202: "192.0.2.0/25 2001:db8::/49",
		provenance.Policy203: "192.0.2.0/26 2001:db8::/50 192.0.2.0/25",
	} {
		for _, p := range feedPrefixes(t, prefixes) {
			records = append(records, provenance.Observation{Prefix: p, Policy: policy})
		}
	}
	for _, blocks := range [][]netip.Prefix{nil, feedPrefixes(t, "192.0.2.0/27 2001:db8::/51")} {
		snap, err := splitIPIntelRecords(records, blocks, nil, needsPolicyCovers(&f))
		if err != nil {
			t.Fatal(err)
		}
		for policy, prefixes := range map[provenance.Policy]string{
			provenance.Policy201: "192.0.2.0/24 198.51.100.0/24 2001:db8::/48",
			provenance.Policy202: "192.0.2.0/25 2001:db8::/49",
			provenance.Policy203: "192.0.2.0/25 2001:db8::/50",
		} {
			want := cover.Difference(feedPrefixes(t, prefixes), blocks)
			if got := snap.policies[policy]; !slices.Equal(got, want) {
				t.Errorf("policy %s = %v, want %v", policy, got, want)
			}
		}
		if got := slices.Concat(snap.blockedV4, snap.blockedV6); !slices.Equal(got, blocks) {
			t.Errorf("blocked = %v, want %v", got, blocks)
		}
		assertIPIntelBlocksExcluded(t, snap)
		slices.Reverse(records)
	}
}

func assertIPIntelBlocksExcluded(t *testing.T, snap sourceSnapshot) {
	t.Helper()
	blocked := slices.Concat(snap.blockedV4, snap.blockedV6)
	for _, prefixes := range snap.policies {
		for _, p := range prefixes {
			for _, other := range blocked {
				if p.Overlaps(other) {
					t.Errorf("%s overlaps %s", p, other)
				}
			}
		}
	}
}

func TestIPIntelSchemaV1Golden(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	f := ipintelTestFlags(t, []ipintelPrefixItem{
		{Prefix: "192.0.2.0/24", Country: "UZ", Source: testSourceBGP, Policy: "201"},
		{Prefix: "192.0.2.0/25", Country: "UZ", Source: testSourceBGP, Policy: "202"},
	}, "")
	f.Target = TargetGoBGPFeed
	f.Multi.GoBGPPolicyFilter = "201"
	f.GoBGPCommunity = "64496:201"
	f.GoBGPLocalPref = "200"
	f.GoBGPNextHop = testIPIntelNextH
	f.GoBGPExcludeFile = filepath.Join(t.TempDir(), "cuts")
	if err := os.WriteFile(f.GoBGPExcludeFile, []byte("203.0.113.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Run(t.Context(), f, "test", discardLogger(), nil); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(f.TargetOutput)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"schema_version":1,"generated_at_utc":"1970-01-01T00:00:00Z","country":"UZ","communities":["64496:201"],"local_pref":200,"next_hop":"192.0.2.10","ipv4_prefixes":["192.0.2.0/24"],"ipv6_prefixes":[],"counts":{"ipv4":1,"ipv6":0},"sha256":"e336915ff179f536c8e8fff8480a5293f82e4db826367068433f337aa7c94601"}` + "\n"
	if string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestIPIntelFilterByAPIPolicy(t *testing.T) {
	t.Parallel()
	records := []provenance.Observation{
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Policy: provenance.Policy201},
		{Prefix: netip.MustParsePrefix("192.0.2.0/25"), Policy: provenance.Policy202},
		{Prefix: netip.MustParsePrefix("2001:db8::/48"), Policy: provenance.Policy201},
		{Prefix: netip.MustParsePrefix("2001:db8::/49"), Policy: provenance.Policy202},
	}
	filter := map[provenance.Policy]bool{provenance.Policy201: true}
	want := feedPrefixes(t, "192.0.2.0/24 2001:db8::/48")
	f := Flags{Target: TargetFile, Source: SourceIPIntel}
	for _, enabled := range []bool{true, false} {
		f.Breaker.Enabled = enabled
		snap, err := splitIPIntelRecords(records, nil, filter, needsPolicyCovers(&f))
		if err != nil {
			t.Fatal(err)
		}
		v4, v6, err := buildIPIntelAggregates(snap, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(v4, want[:1]) || !slices.Equal(v6, want[1:]) {
			t.Errorf("breaker=%t: published %v %v, want %v", enabled, v4, v6, want)
		}
		if enabled && (len(snap.policies) != 1 || !slices.Equal(snap.policies[provenance.Policy201], want)) {
			t.Errorf("filtered policies = %v", snap.policies)
		}
	}
}

func TestIPIntelBlockedPolicyCovers(t *testing.T) {
	t.Parallel()
	f := Flags{Target: TargetGoBGPFeed, Source: SourceIPIntel}
	f.Breaker.Enabled = false
	records := []provenance.Observation{
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Policy: provenance.Policy201},
		{Prefix: netip.MustParsePrefix("2001:db8::/48"), Policy: provenance.Policy201},
		{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Policy: provenance.Policy202},
		{Prefix: netip.MustParsePrefix("2001:db8::/49"), Policy: provenance.PolicyBlock},
	}
	blocks := feedPrefixes(t, "203.0.113.0/24 192.0.2.0/25 2001:db8:1::/48")
	for _, selection := range []string{"", "202"} {
		filter, err := parsePolicyFilter(selection)
		if err != nil {
			t.Fatal(err)
		}
		snap, err := splitIPIntelRecords(records, blocks, filter, needsPolicyCovers(&f))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(snap.blockedV4, feedPrefixes(t, "192.0.2.0/25")) ||
			!slices.Equal(snap.blockedV6, feedPrefixes(t, "2001:db8::/49")) {
			t.Errorf("filter %q: blocked %v %v", selection, snap.blockedV4, snap.blockedV6)
		}
		var want []netip.Prefix
		if selection == "" {
			want = feedPrefixes(t, "192.0.2.128/25 2001:db8:0:8000::/49")
		}
		if got := snap.policies[provenance.Policy201]; !slices.Equal(got, want) {
			t.Errorf("filter %q: policy 201 = %v, want %v", selection, got, want)
		}
		if got := snap.policies[provenance.Policy202]; !slices.Equal(got, feedPrefixes(t, "198.51.100.0/24")) {
			t.Errorf("filter %q: policy 202 = %v", selection, got)
		}
	}
}

func TestIPIntelOriginAndExclusions(t *testing.T) {
	t.Parallel()
	records := []ipintel.PrefixRecord{
		{Prefix: netip.MustParsePrefix(testIPIntelV4), Source: testSourceBGP, Policy: "203", OriginASN: 64496},
		{Prefix: netip.MustParsePrefix(testIPIntelV6), Source: "ipinfo", Policy: "202", OriginASN: 64497},
		{Prefix: netip.MustParsePrefix("192.0.2.0/25"), Source: "ip2location_proxy", Policy: "block", OriginASN: 64496},
		{Prefix: netip.MustParsePrefix("192.0.2.128/25"), Source: "ip2location_proxy", Policy: "ignore"},
	}
	catalog := []ipintel.ASNRecord{{ASN: 64496, Org: "Example ISP"}, {ASN: 64497, Org: "Example Hosting"}}
	f := Flags{Multi: MultiSourceFlags{ExcludeProviderTypes: "hosting"}}
	got, err := ipintelObservations(f, records, catalog, nil)
	if err != nil || len(got.Observations) != 3 {
		t.Fatalf("observations = %v, %v", got, err)
	}
	obs := got.Observations
	if obs[0].OriginASN != 64496 || obs[0].Provider != provenance.ProviderISP || obs[0].Policy != provenance.Policy203 ||
		obs[1].OriginASN != 64497 || obs[1].Provider != provenance.ProviderHosting ||
		obs[1].Policy != provenance.Policy202 || obs[2].Policy != provenance.PolicyBlock {
		t.Fatalf("unexpected attribution: %+v", obs)
	}
	blocks, err := ipintelObservations(f, records[2:], catalog, nil)
	if err != nil || len(blocks.Observations) != 1 || blocks.Observations[0].Policy != provenance.PolicyBlock {
		t.Fatalf("block-only snapshot = %v, %v", blocks, err)
	}
}

func TestIPIntelLocalAuthorityAndGeofeed(t *testing.T) {
	t.Parallel()
	f := ipintelTestFlags(t, []ipintelPrefixItem{
		{Prefix: testIPIntelV4, Country: "UZ", Source: testSourceBGP, Policy: "201"},
		{Prefix: "198.51.100.0/25", Country: "UZ", Source: "ip2location_proxy", Policy: "block"},
		{Prefix: "198.51.100.128/25", Country: "UZ", Source: "rfc8805_geofeed", Policy: "ignore"},
	}, "")
	dir := t.TempDir()
	f.Multi.Sources = "ipintel,geofeed"
	f.Multi.GeofeedSources = filepath.Join(dir, "geofeed.csv")
	f.Multi.BlocklistSources = filepath.Join(dir, "blocks.txt")
	f.ExtrasV4File = filepath.Join(dir, "extras.txt")
	for path, body := range map[string]string{
		f.Multi.GeofeedSources:   "198.51.100.192/26,,,,\n",
		f.Multi.BlocklistSources: "198.51.100.0/27\n",
		f.ExtrasV4File:           "198.51.100.0/26\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := Run(t.Context(), f, "test", discardLogger(), nil); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(f.TargetOutput)
	if err != nil || strings.TrimSpace(string(got)) != "198.51.100.32/27\n198.51.100.128/26" {
		t.Fatalf("unexpected authority resolution: %q, %v", got, err)
	}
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
	f.Multi.Sources = "ipintel"
	f.Target = TargetFile
	f.TargetMode = TargetModeRender
	f.TargetOutput = filepath.Join(dir, "empty.txt")
	assertRejected := func(t *testing.T, flags Flags, want error) {
		t.Helper()
		if err := Run(t.Context(), flags, "test", discardLogger(), nil); !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
		if _, err := os.Stat(flags.TargetOutput); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected output after failure: %v", err)
		}
	}
	assertRejected(t, f, cover.ErrEmptyCover)

	for _, tc := range []struct{ name, first, second, block string }{
		{
			"IPv4", netip.PrefixFrom(netip.AddrFrom4([4]byte{}), 1).String(),
			netip.PrefixFrom(netip.AddrFrom4([4]byte{128}), 1).String(), "192.0.2.0/24",
		},
		{
			"IPv6", netip.PrefixFrom(netip.AddrFrom16([16]byte{}), 1).String(),
			netip.PrefixFrom(netip.AddrFrom16([16]byte{128}), 1).String(), "2001:db8::/48",
		},
	} {
		t.Run("blocked aggregate "+tc.name, func(t *testing.T) {
			t.Parallel()
			flags := ipintelTestFlags(t, []ipintelPrefixItem{
				{Prefix: testIPIntelV4, Country: "UZ", Source: testSourceBGP, Policy: "201"},
				{Prefix: tc.first, Country: "UZ", Source: testSourceBGP, Policy: "201"},
				{Prefix: tc.second, Country: "UZ", Source: testSourceBGP, Policy: "201"},
				{Prefix: tc.block, Country: "UZ", Source: "ip2location_proxy", Policy: "block"},
			}, "")
			assertRejected(t, flags, cover.ErrInvalidPrefix)
		})
	}

	t.Run("ignore only with extras", func(t *testing.T) {
		t.Parallel()
		flags := ipintelTestFlags(t, []ipintelPrefixItem{
			{Prefix: testIPIntelV4, Country: "UZ", Source: "rfc8805_geofeed", Policy: "ignore"},
		}, "")
		flags.Multi.Sources = "ipintel"
		flags.ExtrasV4File = extrasFile
		assertRejected(t, flags, cover.ErrEmptyCover)
	})

	dbipASN := filepath.Join(dir, "dbip-asn.csv")
	dbipCountry := filepath.Join(dir, "dbip-country.csv")
	catalog := filepath.Join(dir, "catalog.json")
	for path, body := range map[string]string{
		dbipASN:     "198.51.100.0,198.51.100.255,64496,Example VPN\n",
		dbipCountry: "198.51.100.0,198.51.100.255,UZ\n",
		catalog:     `[{"asn":64496,"provider_type":"isp"}]`,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, sources := range []string{"ipintel,dbip", "dbip,ipintel"} {
		for _, tc := range []struct {
			name       string
			exclude    string
			byProvider bool
		}{
			{"exclude-provider-types", "vpn", false},
			{"policy-by-provider", "", true},
		} {
			t.Run(strings.ReplaceAll(sources, ",", "_")+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				flags := ipintelTestFlags(t, []ipintelPrefixItem{
					{Prefix: testIPIntelV4, Country: "UZ", Source: testSourceBGP, Policy: "201", ASN: 64496},
				}, `{"asn":64496,"org":"Example ISP"}`)
				flags.Multi.Sources = sources
				flags.Multi.ExcludeProviderTypes = tc.exclude
				flags.Multi.PolicyByProvider = tc.byProvider
				flags.Multi.DBIPASNURL = dbipASN
				flags.Multi.DBIPCountryURL = dbipCountry
				assertRejected(t, flags, providers.ErrFormat)
				flags.Multi.ASNCatalogSource = catalog
				assertRejected(t, flags, providers.ErrFormat)
			})
		}
	}

	srv.prefixes.Store([]ipintelPrefixItem{{Prefix: testIPIntelV4, Country: "UZ", Source: testSourceBGP, Policy: "201"}})
	srv.blocklists.Store(map[string][]string{testListDefault: {}})
	f = baseFlags(srv.server.URL, srv.caFile)
	f.IPIntelBlocklists = testListDefault
	if err := Run(t.Context(), f, "test", discardLogger(), nil); !errors.Is(err, ipintel.ErrEmptyBlocklist) {
		t.Fatalf("empty blocklist got %v, want ipintel.ErrEmptyBlocklist", err)
	}

	zeroV4 := netip.PrefixFrom(netip.AddrFrom4([4]byte{}), 0).String()
	zeroV6 := netip.PrefixFrom(netip.AddrFrom16([16]byte{}), 0).String()
	for _, zero := range []string{zeroV4, zeroV6} {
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
	if err := os.WriteFile(zeroExtras, []byte(zeroV4+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv.statusCode.Store(http.StatusOK)
	f = baseFlags(srv.server.URL, srv.caFile)
	f.ExtrasV4File = zeroExtras
	if err := Run(t.Context(), f, "test", discardLogger(), nil); err == nil || !strings.Contains(err.Error(), "default route") {
		t.Fatalf("zero extra got %v, want default route error", err)
	}
}

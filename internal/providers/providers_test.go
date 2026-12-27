package providers

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json/jsontext"
	"errors"
	"io"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/ioplane/georoute/internal/ipintel"
	"github.com/ioplane/georoute/internal/provenance"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestASNClassificationJoin(t *testing.T) {
	t.Parallel()
	unknown := ASNMeta{Provider: provenance.ProviderUnknown}
	isp := ASNMeta{Provider: provenance.ProviderISP}
	vpn := ASNMeta{Provider: provenance.ProviderVPN}
	conflict := ASNMeta{Provider: provenance.ProviderUnknown, ProviderConflict: true}
	join := func(a, b ASNMeta) ASNMeta {
		left, right := NewSnapshot(), NewSnapshot()
		left.RecordASNInfo(64496, a)
		right.RecordASNInfo(64496, b)
		left.Merge(right)

		return left.ASNs[64496]
	}
	if join(isp, vpn) != conflict || join(ASNMeta{}, isp) != isp {
		t.Fatal("different known providers must conflict and empty providers must be neutral")
	}
	states := []ASNMeta{unknown, isp, vpn, conflict}
	for _, a := range states {
		if join(a, a) != a || join(a, unknown) != a || join(a, conflict) != conflict {
			t.Fatalf("invalid join for %+v", a)
		}
		for _, b := range states {
			if join(a, b) != join(b, a) {
				t.Fatalf("noncommutative join for %+v and %+v", a, b)
			}
			for _, c := range states {
				if join(join(a, b), c) != join(a, join(b, c)) {
					t.Fatalf("nonassociative join for %+v, %+v and %+v", a, b, c)
				}
			}
		}
	}
}

func TestASNConflictInProviderStreams(t *testing.T) {
	t.Parallel()
	check := func(name string, snap *Snapshot, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		meta := snap.ASNs[64496]
		if !meta.ProviderConflict || meta.Provider != provenance.ProviderUnknown {
			t.Errorf("%s lost conflict: %+v", name, meta)
		}
	}
	for _, order := range [][2]string{{"Example ISP", "Example VPN"}, {"Example VPN", "Example ISP"}} {
		a, b := order[0], order[1]
		snap, err := ParseASNCatalogJSON(strings.NewReader(
			`[{"asn":64496,"org":"` + a + `"},{"asn":64496,"org":"` + b + `"}]`))
		check("catalog JSON", snap, err)
		snap, err = ParseASNCatalogCSV(strings.NewReader("64496,UZ,," + a + "\n64496,UZ,," + b + "\n"))
		check("catalog CSV", snap, err)

		snap = NewSnapshot()
		err = ParseIPLocateASNCSV(strings.NewReader(
			"192.0.2.0/25,64496,UZ,,"+a+"\n192.0.2.128/25,64496,UZ,,"+b+"\n"), snap)
		check("IPLocate", snap, err)
		snap, err = ParseIPInfoCSV(strings.NewReader("network,asn,country_code,as_name\n"+
			"192.0.2.0/25,AS64496,UZ,"+a+"\n192.0.2.128/25,AS64496,UZ,"+b+"\n"), "UZ")
		check("IPinfo CSV", snap, err)
		for _, prefix := range []string{`"network":"192.0.2.0/24"`, `"prefixes":[{"netblock":"192.0.2.0/24"}]`} {
			row := `{"asn":"AS64496","country":"UZ",` + prefix + `,"name":"`
			snap, err = ParseIPInfoJSONL(strings.NewReader(row+a+"\"}\n"+row+b+"\"}\n"), "UZ")
			check("IPinfo JSONL "+prefix, snap, err)
		}
	}
}

func TestIPInfoProviderWithoutCountry(t *testing.T) {
	t.Parallel()
	check := func(name string, snap *Snapshot, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		meta := snap.ASNs[64496]
		if meta.Provider != provenance.ProviderVPN || meta.Country != "" || len(snap.Observations) != 0 {
			t.Fatalf("%s: unexpected countryless snapshot: %+v", name, snap)
		}
		snap.RecordASNInfo(64496, ASNMeta{Country: "UZ", Provider: provenance.ProviderISP})
		if !snap.ASNs[64496].ProviderConflict {
			t.Errorf("%s lost the VPN classification", name)
		}
	}
	snap := NewSnapshot()
	err := consumeIPInfoASNDetails(IPInfoASNDetails{ASN: "AS64496", Name: "Example VPN"}, "UZ", false, snap)
	check("API", snap, err)
	snap, err = ParseIPInfoCSV(strings.NewReader("network,asn,country_code,as_name\n192.0.2.0/24,AS64496,,Example VPN\n"), "UZ")
	check("CSV", snap, err)
	snap, err = ParseIPInfoJSONL(strings.NewReader(`{"network":"192.0.2.0/24","asn":"AS64496","as_name":"Example VPN"}`), "UZ")
	check("JSONL", snap, err)
}

func TestIPInfoASNPrefixProvider(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		parent string
		prefix string
	}{
		{"Example VPN", "Example Ltd"},
		{"", "Example VPN"},
	} {
		snap := NewSnapshot()
		err := consumeIPInfoASNDetails(IPInfoASNDetails{
			ASN:      "AS64496",
			Name:     tc.parent,
			Prefixes: []IPInfoASNPrefix{{Netblock: "192.0.2.0/24", Country: "UZ", Name: tc.prefix}},
		}, "UZ", false, snap)
		if err != nil {
			t.Fatal(err)
		}
		if meta := snap.ASNs[64496]; meta.Provider != provenance.ProviderVPN || meta.ProviderConflict {
			t.Errorf("parent %q, prefix %q: expected VPN in catalog, got %+v", tc.parent, tc.prefix, meta)
		}
		if len(snap.Observations) != 1 || snap.Observations[0].Provider != provenance.ProviderVPN {
			t.Errorf("parent %q, prefix %q: expected VPN, got %+v", tc.parent, tc.prefix, snap.Observations)
		}
	}
}

func TestCountryASNsAcrossCatalogs(t *testing.T) {
	t.Parallel()
	info, err := ParseIPInfoCSV(strings.NewReader("network,asn,country_code,as_name\n192.0.2.0/24,AS64496,DE,Example ISP\n"), "UZ")
	if err != nil {
		t.Fatal(err)
	}
	locate := NewSnapshot()
	if err = ParseIPLocateASNCSV(strings.NewReader("198.51.100.0/24,64496,UZ,,Example ISP\n"), locate); err != nil {
		t.Fatal(err)
	}
	for _, order := range [][2]*Snapshot{{info, locate}, {locate, info}} {
		combined := NewSnapshot()
		combined.Merge(order[0])
		combined.Merge(order[1])
		for _, cc := range []string{"DE", "UZ"} {
			if got := combined.CountryASNs(cc); len(got) != 1 || got[64496] != provenance.ProviderISP {
				t.Errorf("first country %s: CountryASNs(%s) = %v", order[0].ASNs[64496].Country, cc, got)
			}
		}
	}
}

func mustToken(t *testing.T, raw string) *ipintel.Token {
	t.Helper()
	tok, err := ipintel.TokenFromBytes([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tok.Zero)

	return tok
}

func gzipBytes(t *testing.T, text string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

func zipSingleCSV(t *testing.T, name, text string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

func TestIPInfoRedirectAndRedaction(t *testing.T) {
	t.Parallel()

	const secret = "test_ipinfo_secret_token_123"
	tok := mustToken(t, secret)

	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("Authorization header leaked across redirect")
		}
		if r.Header.Get("Referer") != "" {
			t.Error("Referer header leaked across redirect")
		}
		csvBody := "network,country,country_code,continent,continent_code,asn,as_name,as_domain\n" +
			"192.0.2.0/25,Uzbekistan,UZ,Asia,AS,AS64496,Uztelecom JSC,uztelecom.uz\n" +
			"192.0.2.128,Uzbekistan,UZ,Asia,AS,AS64496,Uztelecom JSC,uztelecom.uz\n" +
			"2001:db8::1,Uzbekistan,UZ,Asia,AS,AS64496,Uztelecom JSC,uztelecom.uz\n" +
			"192.0.2.192/26,Germany,DE,Europe,EU,AS64497,Example Cloud,example.de\n"
		_, _ = w.Write(gzipBytes(t, csvBody))
	}))
	t.Cleanup(cdn.Close)

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if bearer != secret && r.URL.Query().Get("token") != secret {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}
		http.Redirect(w, r, cdn.URL+"/signed/ipinfo_lite.csv.gz", http.StatusFound)
	}))
	t.Cleanup(api.Close)

	fetcher := NewFetcher(t.TempDir(), "", 10*time.Second, false, true)
	snap, err := FetchIPInfo(t.Context(), fetcher, IPInfoConfig{
		Token:         tok,
		URLOrPath:     api.URL + "/data/ipinfo_lite.csv.gz",
		TargetCountry: "UZ",
	})
	if err != nil {
		t.Fatalf("FetchIPInfo failed: %v", err)
	}
	if len(snap.Observations) != 4 || snap.ASNs[64496].Provider != provenance.ProviderISP {
		t.Fatalf("unexpected ipinfo snapshot: %+v", snap)
	}

	// Verify secret never leaks in transport errors when upstream fails.
	api.Close()
	failingFetcher := NewFetcher(t.TempDir(), "", 2*time.Second, false, true)
	_, err = FetchIPInfo(t.Context(), failingFetcher, IPInfoConfig{
		Token:         tok,
		URLOrPath:     api.URL + "/data/ipinfo_lite.csv.gz",
		TargetCountry: "UZ",
	})
	if !errors.Is(err, ErrDownload) || strings.Contains(err.Error(), secret) {
		t.Fatalf("secret leaked or missing error: %v", err)
	}
}

func TestIPLocateDBIPAndIP2LocationAdapters(t *testing.T) {
	t.Parallel()

	asnZip := zipSingleCSV(t, "ip-to-asn.csv",
		"network,asn,country_code,name,org,domain\n"+
			"198.51.100.0/24,64500,UZ,UZTELECOM,Uzbektelecom JSC,uztelecom.uz\n")
	countryZip := zipSingleCSV(t, "ip-to-country.csv",
		"network,continent_code,country_code,country_name\n"+
			"198.51.100.0/24,AS,UZ,Uzbekistan\n")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/iplocate/asn"):
			_, _ = w.Write(asnZip)
		case strings.HasPrefix(r.URL.Path, "/iplocate/country"):
			_, _ = w.Write(countryZip)
		case r.Method == http.MethodHead && strings.Contains(r.URL.Path, "2026-12"):
			w.WriteHeader(http.StatusNotFound)
		case strings.Contains(r.URL.Path, "dbip-asn-lite-2026-11.csv.gz"):
			_, _ = w.Write(gzipBytes(t, "198.51.100.0,198.51.100.255,64500,Uzbektelecom JSC\n"))
		case strings.Contains(r.URL.Path, "dbip-country-lite-2026-11.csv.gz"):
			_, _ = w.Write(gzipBytes(t, "198.51.100.0,198.51.100.127,UZ\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	fetcher := NewFetcher(t.TempDir(), "", 10*time.Second, false, true)
	tok := mustToken(t, "iplocate_api_key_fixture")

	iplSnap, err := FetchIPLocate(t.Context(), fetcher, IPLocateConfig{
		Token:          tok,
		CountryURLPath: srv.URL + "/iplocate/country.zip",
		ASNURLPath:     srv.URL + "/iplocate/asn.zip",
		TargetCountry:  "UZ",
	})
	if err != nil || len(iplSnap.Observations) != 1 {
		t.Fatalf("FetchIPLocate = %+v, err=%v", iplSnap, err)
	}

	dbipSnap, err := FetchDBIP(t.Context(), fetcher, DBIPConfig{
		BaseURL:       srv.URL,
		TargetCountry: "UZ",
		Now:           time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
	})
	if err != nil || len(dbipSnap.Observations) != 1 {
		t.Fatalf("FetchDBIP = %+v, err=%v", dbipSnap, err)
	}

	// IP2Location IPV6.CSV embeds IPv4 inside ::ffff:0:0/96 (281470681743360 + ipv4_uint32).
	// 203.0.113.0 = 3405803776 -> 281470681743360 + 3405803776 = 281474087547136
	// 203.0.113.255 = 3405804031 -> 281470681743360 + 3405804031 = 281474087547391
	ip2Path := filepath.Join(t.TempDir(), "db1.csv")
	ip2Data := `"281474087547136","281474087547391","UZ","Uzbekistan"` + "\n"
	if writeErr := os.WriteFile(ip2Path, []byte(ip2Data), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	pxPath := filepath.Join(t.TempDir(), "px2.csv")
	pxData := `"281474087547264","281474087547391","VPN","UZ","Uzbekistan"` + "\n"
	if writeErr := os.WriteFile(pxPath, []byte(pxData), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	ip2Snap, err := FetchIP2Location(t.Context(), fetcher, IP2LocationConfig{
		DBFileOrCode:  ip2Path,
		PXFileOrCode:  pxPath,
		TargetCountry: "UZ",
	})
	if err != nil {
		t.Fatalf("FetchIP2Location failed: %v", err)
	}
	merged, err := provenance.Merge(ip2Snap.Observations, provenance.MergeOptions{TargetCountry: "UZ"})
	if err != nil {
		t.Fatalf("Merge IP2Location+IP2Proxy: %v", err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/25")}
	if !slices.Equal(merged.IPv4, want) {
		t.Fatalf("IP2Location minus PX2 proxy = %v, want %v", merged.IPv4, want)
	}
}

func TestRIRIPv4Bounds(t *testing.T) {
	t.Parallel()
	const start = "192.0.2.0"
	octets := netip.MustParseAddr(start).As4()
	base := uint64(binary.BigEndian.Uint32(octets[:]))
	last := u64ToIPv4(maxIPv4U64)
	for _, tc := range []struct {
		name  string
		start string
		count uint64
	}{
		{"zero", start, 0},
		{"past-end", start, maxIPv4U64 - base + 2},
		{"wrap", start, math.MaxUint64 - base + 1 + 256},
		{"max-count", start, math.MaxUint64},
		{"past-last-address", last.String(), 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			row := "ripencc|UZ|ipv4|" + tc.start + "|" + strconv.FormatUint(tc.count, 10) + "|20200101|allocated"
			snap, err := ParseRIRDelegated(strings.NewReader(row), "UZ")
			if !errors.Is(err, ErrFormat) || snap != nil {
				t.Fatalf("got %+v, %v, want no snapshot and ErrFormat", snap, err)
			}
			if tc.count != 0 && !strings.Contains(err.Error(), "RIR IPv4 range overflow") {
				t.Fatalf("expected rejection before CIDR conversion, got %v", err)
			}
		})
	}
	snap := NewSnapshot()
	if err := consumeRIRIPv4("UZ", last.String(), "1", snap); err != nil {
		t.Fatal(err)
	}
	if len(snap.Observations) != 1 || snap.Observations[0].Prefix != netip.PrefixFrom(last, 32) {
		t.Fatalf("expected the last IPv4 host, got %+v", snap.Observations)
	}
}

func TestEmptyRangeRejected(t *testing.T) {
	t.Parallel()
	prefixes, err := rangePrefixes(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.0"))
	if !errors.Is(err, ErrFormat) || len(prefixes) != 0 {
		t.Fatalf("got %v, %v, want no prefixes and ErrFormat", prefixes, err)
	}
}

func TestRIRGeofeedMRTandASNCatalog(t *testing.T) {
	t.Parallel()

	rirData := "2|ripencc|20261226|3|19830705|20261226|+0000\n" +
		"ripencc|*|ipv4|*|1|summary\n" +
		"ripencc|*|ipv6|*|1|summary\n" +
		"ripencc|*|asn|*|1|summary\n" +
		"ripencc|UZ|asn|64496|2|20200101|allocated\n" +
		"ripencc|UZ|ipv4|192.0.2.0|256|20200101|allocated\n" +
		"ripencc|UZ|ipv6|2001:db8:42::|48|20200101|allocated\n"
	rirSnap, err := ParseRIRDelegated(strings.NewReader(rirData), "UZ")
	if err != nil {
		t.Fatalf("ParseRIRDelegated: %v", err)
	}
	if len(rirSnap.CountryASNs("UZ")) != 2 || len(rirSnap.Observations) != 2 {
		t.Fatalf("unexpected RIR snapshot: %+v", rirSnap)
	}

	gfData := "# RFC 8805 geofeed\n" +
		"192.0.2.0/25,UZ,UZ-TK,Tashkent,\n" +
		"192.0.2.128/25,,,,\n"
	gfSnap, err := ParseGeofeedCSV(strings.NewReader(gfData), "UZ")
	if err != nil || len(gfSnap.Observations) != 2 || gfSnap.Observations[1].Policy != provenance.PolicyIgnore {
		t.Fatalf("ParseGeofeedCSV: %+v, err=%v", gfSnap, err)
	}

	catSnap, err := ParseASNCatalogJSON(strings.NewReader(
		`[{"asn":"AS64496","country":"UZ","provider_type":"isp","org":"Uztelecom"}]`,
	))
	if err != nil || catSnap.ASNs[64496].Provider != provenance.ProviderISP {
		t.Fatalf("ParseASNCatalogJSON: %+v, err=%v", catSnap, err)
	}

	mrtStream := buildMRTEntries(netip.MustParsePrefix("192.0.2.0/25"), mrtASPath(64496))
	mrtSnap, err := ParseMRTTableDumpV2(
		bytes.NewReader(mrtStream),
		"UZ",
		map[uint32]provenance.ProviderType{64496: provenance.ProviderISP},
	)
	if err != nil {
		t.Fatalf("ParseMRTTableDumpV2: %v", err)
	}
	if len(mrtSnap.DFZRoutes) != 1 || len(mrtSnap.Observations) != 1 || mrtSnap.Observations[0].OriginASN != 64496 {
		t.Fatalf("unexpected MRT snapshot: %+v", mrtSnap)
	}

	testFetchWrappersAndBGPKIT(t, mrtStream)
}

func testFetchWrappersAndBGPKIT(t *testing.T, mrtStream []byte) {
	t.Helper()
	dir := t.TempDir()

	rirFile := filepath.Join(dir, "delegated-ripencc")
	if err := os.WriteFile(rirFile, []byte("ripencc|UZ|ipv4|198.51.100.0|256|20200101|assigned\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gfFile := filepath.Join(dir, "geofeed.csv")
	if err := os.WriteFile(gfFile, []byte("198.51.100.0/25,UZ,UZ-TK,Tashkent,\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vrpFile := filepath.Join(dir, "vrp.json")
	if err := os.WriteFile(vrpFile, []byte(`{"roas":[{"asn":"AS64496","prefix":"192.0.2.0/24","maxLength":25}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	catCSV := filepath.Join(dir, "asns.csv")
	if err := os.WriteFile(catCSV, []byte("asn,country,provider_type,org,domain\nAS64496,UZ,isp,Uztelecom,uztelecom.uz\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ipinfoRange := filepath.Join(dir, "country_asn.csv")
	rangeBody := "start_ip,end_ip,country,asn,as_name,as_domain,is_anonymous\n" +
		"192.0.2.0,192.0.2.127,UZ,AS64496,Uztelecom,uztelecom.uz,false\n" +
		"192.0.2.128,192.0.2.255,UZ,AS64499,Anon VPN,vpn.example,true\n"
	if err := os.WriteFile(ipinfoRange, []byte(rangeBody), 0o600); err != nil {
		t.Fatal(err)
	}
	mrtGzFile := filepath.Join(dir, "rib.mrt.gz")
	if err := os.WriteFile(mrtGzFile, gzipBytes(t, string(mrtStream)), 0o600); err != nil {
		t.Fatal(err)
	}

	fetcher := NewFetcher(filepath.Join(dir, "cache"), "", 5*time.Second, false, true)
	if _, err := FetchRIR(t.Context(), fetcher, RIRConfig{TargetCountry: "UZ", URLsOrPaths: []string{rirFile}}); err != nil {
		t.Fatalf("FetchRIR: %v", err)
	}
	if _, err := FetchGeofeeds(t.Context(), fetcher, GeofeedConfig{TargetCountry: "UZ", Sources: []string{gfFile}}); err != nil {
		t.Fatalf("FetchGeofeeds: %v", err)
	}
	if _, err := FetchVRPTable(t.Context(), fetcher, vrpFile, time.Minute); err != nil {
		t.Fatalf("FetchVRPTable: %v", err)
	}
	catSnap, err := FetchASNCatalog(t.Context(), fetcher, catCSV, time.Minute)
	if err != nil || catSnap.ASNs[64496].Provider != provenance.ProviderISP {
		t.Fatalf("FetchASNCatalog CSV: %+v, %v", catSnap, err)
	}
	ipSnap, err := FetchIPInfo(t.Context(), fetcher, IPInfoConfig{URLOrPath: ipinfoRange, TargetCountry: "UZ"})
	if err != nil || len(ipSnap.Observations) != 2 || ipSnap.Observations[1].Policy != provenance.PolicyBlock {
		t.Fatalf("FetchIPInfo range+anonymous: %+v, %v", ipSnap, err)
	}
	mrtSnap, err := FetchMRT(t.Context(), fetcher, MRTConfig{
		TargetCountry: "UZ",
		Sources:       []string{mrtGzFile},
		TargetASNs:    catSnap.CountryASNs("UZ"),
	})
	if err != nil || len(mrtSnap.Observations) != 1 {
		t.Fatalf("FetchMRT gz: %+v, %v", mrtSnap, err)
	}
}

func TestIPInfoCSVInvalidFlags(t *testing.T) {
	t.Parallel()
	for _, col := range []string{
		"is_anonymous", "is_vpn", "is_proxy", "is_tor", "is_relay", "is_anycast", "is_mobile", "is_hosting",
	} {
		t.Run(col, func(t *testing.T) {
			t.Parallel()
			header := "network,country_code,asn," + col + "\n"
			for _, token := range []string{"yes", "t", "2", "corrupted", "vpn"} {
				body := header + "192.0.2.0/24,UZ,AS64496,0\n198.51.100.0/24,UZ,AS64497," + token + "\n"
				snap, err := ParseIPInfoCSV(strings.NewReader(body), "UZ")
				if !errors.Is(err, ErrFormat) || snap != nil {
					t.Fatalf("%q: got %+v, %v, want no snapshot and ErrFormat", token, snap, err)
				}
			}
		})
	}
	body := "network,country_code,vpn,hosting\n192.0.2.0/24,UZ,true,corrupted\n"
	snap, err := ParseIPInfoCSV(strings.NewReader(body), "UZ")
	if !errors.Is(err, ErrFormat) || snap != nil {
		t.Fatalf("true VPN hid invalid hosting flag: %+v, %v", snap, err)
	}
}

func TestIPInfoCSVFlags(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		column   string
		token    string
		provider provenance.ProviderType
	}{
		{"is_vpn", "", provenance.ProviderISP},
		{"is_vpn", "false", provenance.ProviderISP},
		{"is_vpn", "FALSE", provenance.ProviderISP},
		{"is_vpn", "0", provenance.ProviderISP},
		{"is_vpn", "1", provenance.ProviderVPN},
		{"is_anonymous", "true", provenance.ProviderVPN},
		{"is_proxy", "TRUE", provenance.ProviderVPN},
		{"is_tor", " True ", provenance.ProviderVPN},
		{"is_relay", "1", provenance.ProviderVPN},
		{"is_anycast", "1", provenance.ProviderCDN},
		{"is_mobile", "1", provenance.ProviderMobile},
		{"is_hosting", "1", provenance.ProviderHosting},
	} {
		body := "network,country_code,as_type," + tc.column + "\n192.0.2.0/24,UZ,isp," + tc.token + "\n"
		snap, err := ParseIPInfoCSV(strings.NewReader(body), "UZ")
		if err != nil || len(snap.Observations) != 1 {
			t.Fatalf("%s=%q: got %+v, %v", tc.column, tc.token, snap, err)
		}
		obs := snap.Observations[0]
		wantBlock := tc.provider == provenance.ProviderVPN
		if obs.Provider != tc.provider || (obs.Policy == provenance.PolicyBlock) != wantBlock {
			t.Errorf("%s=%q: want %s, got %+v", tc.column, tc.token, tc.provider, obs)
		}
	}
}

func TestFetchSingleIPInfoASNMismatch(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"mismatch":  `{"asn":"AS64497"}`,
		"missing":   `{}`,
		"empty":     `{"asn":""}`,
		"malformed": `{"asn":"AS64496x"}`,
		"bare":      `{"asn":"64496"}`,
		"padded":    `{"asn":" AS64496 "}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/AS64496/json" {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
				if _, err := io.WriteString(w, body); err != nil {
					t.Errorf("write response: %v", err)
				}
			}))
			t.Cleanup(srv.Close)
			baseURL, err := resolveIPInfoAPIBase(srv.URL, true)
			if err != nil {
				t.Fatal(err)
			}
			fetcher := NewFetcher("", "", 5*time.Second, true, true)
			got, err := fetchSingleIPInfoASN(t.Context(), fetcher, baseURL, mustToken(t, "example-token"), 64496)
			if !errors.Is(err, ErrFormat) || got.ASN != "" {
				t.Fatalf("got %+v, %v, want no details and ErrFormat", got, err)
			}
		})
	}
}

func TestIPInfoBatchRejectsPartialSnapshot(t *testing.T) {
	t.Parallel()
	const (
		first  = `{"asn":"AS64496","country":"UZ","prefixes":[{"netblock":"192.0.2.0/24"}]}`
		second = `{"asn":"AS64497"}`
		extra  = `{"asn":"AS64498"}`
	)
	for name, entries := range map[string]map[string]string{
		"missing":        {},
		"extra":          {"AS64497": second, "AS64498": extra},
		"substitution":   {"AS64498": extra},
		"malformed-key":  {"AS64497x": second},
		"alias-key":      {"as64497": second},
		"unexpected-key": {"AS64497": second, "error": `{}`},
		"mismatch":       {"AS64497": first},
		"malformed-asn":  {"AS64497": `{"asn":"64497"}`},
		"empty-asn":      {"AS64497": `{"asn":""}`},
		"null-asn":       {"AS64497": `{"asn":null}`},
		"invalid-entry":  {"AS64497": `[]`},
		"invalid-prefix": {"AS64497": `{"asn":"AS64497","prefixes":[{"netblock":"198.51.100.1/24"}]}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			batch := map[string]jsontext.Value{"AS64496": jsontext.Value(first)}
			for key, body := range entries {
				batch[key] = jsontext.Value(body)
			}
			snap := NewSnapshot()
			snap.RecordASNInfo(64496, ASNMeta{Country: "DE", Provider: provenance.ProviderISP})
			before := maps.Clone(snap.ASNs)
			err := consumeIPInfoBatchMap(batch, []uint32{64496, 64497}, "UZ", false, snap)
			if !errors.Is(err, ErrFormat) {
				t.Fatalf("got %v, want ErrFormat", err)
			}
			if !maps.Equal(snap.ASNs, before) || len(snap.additionalCountries) != 0 || len(snap.Observations) != 0 {
				t.Fatalf("batch changed snapshot on error: %+v", snap)
			}
		})
	}
}

func TestIPInfoASNBatchAndJSONL(t *testing.T) {
	t.Parallel()

	const secret = "test_ipinfo_bearer_secret"
	tok := mustToken(t, secret)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}
		switch r.URL.Path {
		case "/AS64496/json":
			_, _ = w.Write([]byte(`{
				"asn":"AS64496","name":"Uzbektelecom JSC","country":"UZ","domain":"uztelecom.uz","type":"isp",
				"prefixes":[
					{"netblock":"192.0.2.0/25","country":"UZ","rpki_status":"valid"},
					{"netblock":"192.0.2.128/25","country":"UZ","rpki_status":"invalid:origin"}
				],
				"prefixes6":[{"netblock":"2001:db8:10::/48","country":"UZ","rpki_status":"valid"}]
			}`))
		case "/batch":
			_, _ = w.Write([]byte(`{
				"AS64496":{
					"asn":"AS64496","name":"Uzbektelecom JSC","country":"UZ","domain":"uztelecom.uz","type":"isp",
					"prefixes":[{"netblock":"192.0.2.0/25","country":"UZ","rpki_status":"valid"}]
				},
				"AS64497":{
					"asn":"AS64497","name":"Example Hosting LLC","country":"UZ","domain":"host.uz","type":"hosting",
					"prefixes":[{"netblock":"198.51.100.0/24","country":"UZ","rpki_status":"not_found"}]
				}
			}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	fetcher := NewFetcher("", "", 5*time.Second, true, true)

	// 1. Single ASN lookup (/AS64496/json) with RejectRPKIInvalid=true drops invalid:origin netblock.
	singleSnap, err := FetchIPInfoASNBatch(t.Context(), fetcher, IPInfoASNBatchConfig{
		Token:             tok,
		APIBaseURL:        srv.URL,
		TargetCountry:     "UZ",
		ASNs:              []uint32{64496},
		RejectRPKIInvalid: true,
	})
	if err != nil {
		t.Fatalf("FetchIPInfoASNBatch single failed: %v", err)
	}
	if len(singleSnap.Observations) != 2 {
		t.Fatalf("expected 2 valid RPKI prefixes (1 v4 + 1 v6), got %+v", singleSnap.Observations)
	}

	// 2. Multi-ASN batch lookup (/batch?filter=1).
	batchSnap, err := FetchIPInfoASNBatch(t.Context(), fetcher, IPInfoASNBatchConfig{
		Token:         tok,
		APIBaseURL:    srv.URL,
		TargetCountry: "UZ",
		ASNs:          []uint32{64497, 64496, 64497},
	})
	if err != nil {
		t.Fatalf("FetchIPInfoASNBatch batch failed: %v", err)
	}
	if len(batchSnap.Observations) != 2 || batchSnap.ASNs[64497].Provider != provenance.ProviderHosting {
		t.Fatalf("unexpected batch snapshot: %+v", batchSnap)
	}

	// 3. NDJSON (.json.gz) database stream (ipinfo_lite.json.gz + Plus privacy object).
	jsonlPath := filepath.Join(t.TempDir(), "ipinfo_plus.json.gz")
	jsonlBody := `{"network":"192.0.2.0/24","country_code":"UZ","asn":"AS64496","as_name":"Uztelecom","as_type":"isp"}` + "\n" +
		`{"network":"198.51.100.0/24","country_code":"UZ","asn":"AS64498","privacy":{"vpn":true}}` + "\n"
	if writeErr := os.WriteFile(jsonlPath, gzipBytes(t, jsonlBody), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	jsonSnap, err := FetchIPInfo(t.Context(), fetcher, IPInfoConfig{
		URLOrPath:     jsonlPath,
		TargetCountry: "UZ",
	})
	if err != nil {
		t.Fatalf("FetchIPInfo JSONL failed: %v", err)
	}
	if len(jsonSnap.Observations) != 2 || jsonSnap.Observations[1].Policy != provenance.PolicyBlock {
		t.Fatalf("unexpected JSONL snapshot: %+v", jsonSnap)
	}
}

func mrtASPath(originASN uint32) []byte {
	attr := []byte{bgpAttrTransitiveBit, bgpAttrTypeASPath, 6, asPathSegSequence, 1}

	return binary.BigEndian.AppendUint32(attr, originASN)
}

func buildMRTEntries(p netip.Prefix, attributes ...[]byte) []byte {
	var out bytes.Buffer
	writeMRTRecord := func(subType uint16, body []byte) {
		var hdr [12]byte
		binary.BigEndian.PutUint32(hdr[0:4], 1700000000)
		binary.BigEndian.PutUint16(hdr[4:6], mrtTypeTableDumpV2)
		binary.BigEndian.PutUint16(hdr[6:8], subType)
		binary.BigEndian.PutUint32(hdr[8:12], uint32(len(body)))
		out.Write(hdr[:])
		out.Write(body)
	}

	// One IPv4 peer with a two-octet ASN. Every RIB entry references peer zero.
	peers := []byte{192, 0, 2, 1, 0, 0, 0, 1, 0, 192, 0, 2, 2, 192, 0, 2, 2}
	writeMRTRecord(mrtSubPeerIndexTable, binary.BigEndian.AppendUint16(peers, 64496))

	// Subtype 2: RIB_IPV4_UNICAST
	rib := binary.BigEndian.AppendUint32(nil, 1) // sequence
	b4 := p.Addr().As4()
	octets := (p.Bits() + 7) / 8
	rib = append(rib, byte(p.Bits()))
	rib = append(rib, b4[:octets]...)
	rib = binary.BigEndian.AppendUint16(rib, uint16(len(attributes)))
	for _, attr := range attributes {
		rib = binary.BigEndian.AppendUint16(rib, 0)          // peer index
		rib = binary.BigEndian.AppendUint32(rib, 1700000000) // originated time
		rib = binary.BigEndian.AppendUint16(rib, uint16(len(attr)))
		rib = append(rib, attr...)
	}
	writeMRTRecord(mrtSubRIBIPv4Unicast, rib)

	return out.Bytes()
}

func TestMRTDFZOrigins(t *testing.T) {
	t.Parallel()
	p := netip.MustParsePrefix("192.0.2.0/24")
	valid := mrtASPath(64496)
	extended := slices.Concat([]byte{0x50, bgpAttrTypeASPath, 0}, valid[2:])
	set := mrtASPath(64496)
	set[3] = asPathSegSet
	transit := slices.Concat(mrtASPath(0), valid[3:])
	transit[2] = 12
	multi := slices.Concat(mrtASPath(64497), valid[3:])
	multi[2] = 12
	setFirst := slices.Clone(multi)
	setFirst[3] = asPathSegSet
	confedSetFirst := slices.Clone(multi)
	confedSetFirst[3] = asPathSegConfedSet
	for _, tc := range []struct {
		name  string
		attrs [][]byte
		want  []provenance.DFZRoute
	}{
		{name: "empty RIB"},
		{name: "missing path", attrs: [][]byte{nil}},
		{name: "empty path", attrs: [][]byte{{0x40, bgpAttrTypeASPath, 0}}},
		{name: "AS0 origin", attrs: [][]byte{mrtASPath(0)}},
		{name: "AS0 in earlier segment", attrs: [][]byte{transit}},
		{name: "ambiguous set", attrs: [][]byte{set}},
		{name: "set before sequence", attrs: [][]byte{setFirst}},
		{name: "confederation set before sequence", attrs: [][]byte{confedSetFirst}},
		{
			name:  "last sequence after another attribute",
			attrs: [][]byte{slices.Concat([]byte{0x40, 1, 1, 0}, multi)},
			want:  []provenance.DFZRoute{{Prefix: p, OriginASN: 64496}},
		},
		{
			name:  "multiple origins without target ASNs",
			attrs: [][]byte{mrtASPath(0), extended, mrtASPath(65536), mrtASPath(65536)},
			want:  []provenance.DFZRoute{{Prefix: p, OriginASN: 64496}, {Prefix: p, OriginASN: 65536}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			data := buildMRTEntries(p, tc.attrs...)
			snap, err := ParseMRTTableDumpV2(bytes.NewReader(data), "UZ", nil)
			if err != nil || !slices.Equal(snap.DFZRoutes, tc.want) || len(snap.Observations) != 0 {
				t.Fatalf("got %+v, %v, want DFZ routes %+v only", snap, err, tc.want)
			}
		})
	}
}

func TestMRTCorruptPathDiscardsSnapshot(t *testing.T) {
	t.Parallel()
	p := netip.MustParsePrefix("203.0.113.0/24")
	valid := mrtASPath(64496)
	trailing := slices.Concat(valid, []byte{asPathSegSequence})
	trailing[2]++
	afterSet := slices.Clone(trailing)
	afterSet[3] = asPathSegSet
	for name, attr := range map[string][]byte{
		"short header":       {0x40, bgpAttrTypeASPath},
		"short extended":     {0x50, bgpAttrTypeASPath, 0},
		"truncated value":    valid[:len(valid)-1],
		"short segment":      {0x40, bgpAttrTypeASPath, 2, asPathSegSequence, 1},
		"zero count":         {0x40, bgpAttrTypeASPath, 2, asPathSegSequence, 0},
		"unknown segment":    slices.Concat([]byte{0x40, bgpAttrTypeASPath, 6, 5}, valid[4:]),
		"invalid flags":      slices.Concat([]byte{0x80}, valid[1:]),
		"duplicate path":     slices.Concat(valid, valid),
		"trailing segment":   trailing,
		"short after set":    afterSet,
		"trailing attribute": slices.Concat(valid, []byte{0x40}),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			data := buildMRTEntries(p, valid, attr)
			snap, err := ParseMRTTableDumpV2(bytes.NewReader(data), "UZ", nil)
			if !errors.Is(err, ErrFormat) || snap != nil {
				t.Fatalf("corrupt path produced %+v, %v", snap, err)
			}
		})
	}
}

func TestMRTRequiresIndexedPeer(t *testing.T) {
	t.Parallel()
	attr := mrtASPath(64496)
	data := buildMRTEntries(netip.MustParsePrefix("192.0.2.0/24"), attr)
	ribOffset := mrtHeaderLen + int(binary.BigEndian.Uint32(data[8:12]))
	badIndex := slices.Clone(data)
	binary.BigEndian.PutUint16(badIndex[len(data)-len(attr)-ribEntryFixedHdrLen:], 1)
	for _, stream := range [][]byte{data[ribOffset:], badIndex} {
		snap, err := ParseMRTTableDumpV2(bytes.NewReader(stream), "UZ", nil)
		if !errors.Is(err, ErrFormat) || snap != nil {
			t.Fatalf("invalid peer reference produced %+v, %v", snap, err)
		}
	}
}

func TestMRTUncountedEntry(t *testing.T) {
	t.Parallel()
	attr := mrtASPath(64496)
	data := buildMRTEntries(netip.MustParsePrefix("192.0.2.0/24"), attr)
	countOffset := len(data) - len(attr) - ribEntryFixedHdrLen - 2
	binary.BigEndian.PutUint16(data[countOffset:], 0)
	snap, err := ParseMRTTableDumpV2(bytes.NewReader(data), "UZ", nil)
	if !errors.Is(err, ErrFormat) || snap != nil {
		t.Fatalf("uncounted entry produced %+v, %v", snap, err)
	}
}

func TestFailClosedCountryAndASNParsing(t *testing.T) {
	t.Parallel()

	for _, badPair := range [][2]string{
		{"OT", "UZ"},
		{"ot", ""},
		{"UZ", "OT"},
		{"ZZ", "UZ"},
		{"UZ", "ZZ"},
	} {
		if got, ok := EffectiveCountry(badPair[0], badPair[1]); ok {
			t.Fatalf("EffectiveCountry(%q, %q) = (%q, true), want rejected", badPair[0], badPair[1], got)
		}
	}

	for _, blank := range []string{"", "  ", "-"} {
		asn, err := ParseASNOptional(blank)
		if err != nil || asn != 0 {
			t.Fatalf("ParseASNOptional(%q) = (%d, %v), want (0, nil)", blank, asn, err)
		}
	}
	for _, badASN := range []string{"0", "AS0", "as0", "AS", "AS-64496", "AS64496x", "4294967296", "-5"} {
		if asn, err := ParseASNOptional(badASN); !errors.Is(err, ErrFormat) {
			t.Fatalf("ParseASNOptional(%q) = (%d, %v), want ErrFormat", badASN, asn, err)
		}
	}
	if gapASN, err := ParseASNCatalogOptional("AS0"); err != nil || gapASN != 0 {
		t.Fatalf("ParseASNCatalogOptional(AS0) = (%d, %v), want (0, nil)", gapASN, err)
	}
	if _, err := ParseASNCatalogOptional("AS_CORRUPT"); !errors.Is(err, ErrFormat) {
		t.Fatalf("ParseASNCatalogOptional(AS_CORRUPT) = %v, want ErrFormat", err)
	}

	// Malformed, short-row, duplicate-key, or AS0 origin ASNs in IPinfo CSV/JSONL must fail closed.
	badCSV := "network,country_code,asn\n192.0.2.0/24,UZ,AS0\n"
	if _, err := ParseIPInfoCSV(strings.NewReader(badCSV), "UZ"); !errors.Is(err, ErrFormat) {
		t.Fatalf("ParseIPInfoCSV with AS0 = %v, want ErrFormat", err)
	}
	shortCSV := "network,country_code,asn\n192.0.2.0/24,UZ\n"
	if _, err := ParseIPInfoCSV(strings.NewReader(shortCSV), "UZ"); !errors.Is(err, ErrFormat) {
		t.Fatalf("ParseIPInfoCSV with truncated row = %v, want ErrFormat", err)
	}
	dupColCSV := "network,country_code,asn,asn\n192.0.2.0/24,UZ,AS0,\n"
	if _, err := ParseIPInfoCSV(strings.NewReader(dupColCSV), "UZ"); !errors.Is(err, ErrFormat) {
		t.Fatalf("ParseIPInfoCSV with duplicate asn column = %v, want ErrFormat", err)
	}
	dupAliasCSV := "network,country_code,as_type,type\n192.0.2.0/24,UZ,vpn,isp\n"
	if _, err := ParseIPInfoCSV(strings.NewReader(dupAliasCSV), "UZ"); !errors.Is(err, ErrFormat) {
		t.Fatalf("ParseIPInfoCSV with conflicting as_type/type aliases = %v, want ErrFormat", err)
	}
	badJSONL := `{"network":"192.0.2.0/24","country":"UZ","asn":"AS-INVALID"}` + "\n"
	if _, err := ParseIPInfoJSONL(strings.NewReader(badJSONL), "UZ"); !errors.Is(err, ErrFormat) {
		t.Fatalf("ParseIPInfoJSONL with malformed ASN = %v, want ErrFormat", err)
	}
	dupKeyJSONL := `{"network":"192.0.2.0/24","country":"UZ","asn":"AS0","asn":""}` + "\n"
	if _, err := ParseIPInfoJSONL(strings.NewReader(dupKeyJSONL), "UZ"); !errors.Is(err, ErrFormat) {
		t.Fatalf("ParseIPInfoJSONL duplicate asn key = %v, want ErrFormat", err)
	}
	if _, err := ParseASNCatalogJSON(strings.NewReader(`[{"asn":"AS-BAD","org":"Example"}]`)); !errors.Is(err, ErrFormat) {
		t.Fatalf("ParseASNCatalogJSON malformed ASN = %v, want ErrFormat", err)
	}
	if _, err := ParseASNCatalogJSON(strings.NewReader(`[{"asn":64496.000000000001,"org":"Example"}]`)); !errors.Is(err, ErrFormat) {
		t.Fatalf("ParseASNCatalogJSON fractional ASN = %v, want ErrFormat", err)
	}
	if _, err := ParseASNCatalogCSV(strings.NewReader("asn,org\nAS-BAD,Example\n")); !errors.Is(err, ErrFormat) {
		t.Fatalf("ParseASNCatalogCSV malformed ASN = %v, want ErrFormat", err)
	}
	shortCatCSV := "asn,country,provider_type,org,domain\nAS64496,UZ\n"
	if _, err := ParseASNCatalogCSV(strings.NewReader(shortCatCSV)); !errors.Is(err, ErrFormat) {
		t.Fatalf("ParseASNCatalogCSV truncated row under header = %v, want ErrFormat", err)
	}
	// 5-column catalog rows with reserved "OT" or "-" country must keep 5-column org/provider layout.
	for _, col2 := range []string{"OT", "-"} {
		otCatSnap, err := ParseASNCatalogCSV(strings.NewReader("AS64496," + col2 + ",,Mullvad VPN,mullvad.example\n"))
		if err != nil {
			t.Fatalf("ParseASNCatalogCSV 5-column %q row failed: %v", col2, err)
		}
		if meta := otCatSnap.ASNs[64496]; meta.Country != "" || meta.Provider != provenance.ProviderVPN {
			t.Fatalf("unexpected 5-column %q catalog meta: %+v", col2, meta)
		}
	}
	// 4-column Stanford ASdb layout (including 2-letter ISP name under explicit header) must preserve Org.
	asdbSnap, err := ParseASNCatalogCSV(
		strings.NewReader("asn,org,category,subcategory\nAS64496,BT,Computer and Information Technology,ISP\n" +
			"AS64497,Mullvad VPN,Computer and Information Technology,Other\n"),
	)
	if err != nil {
		t.Fatalf("ParseASNCatalogCSV 4-column ASdb row failed: %v", err)
	}
	if meta := asdbSnap.ASNs[64496]; meta.Country != "" || meta.Org != "BT" {
		t.Fatalf("unexpected 4-column 2-letter org ASdb meta: %+v", meta)
	}
	if meta := asdbSnap.ASNs[64497]; meta.Org != "Mullvad VPN" || meta.Provider != provenance.ProviderVPN {
		t.Fatalf("unexpected 4-column ASdb meta: %+v", meta)
	}
}

func TestFailClosedCIDRsTruncationAndIPLocateFallback(t *testing.T) {
	t.Parallel()

	for _, badNetblock := range []string{"192.0.2.5/24", "0.0.0.0/0", "::/0", "::ffff:192.0.2.0/120"} {
		snap := NewSnapshot()
		err := consumeIPInfoASNDetails(IPInfoASNDetails{
			ASN:      "AS64496",
			Country:  "UZ",
			Prefixes: []IPInfoASNPrefix{{Netblock: badNetblock, Country: "UZ"}},
		}, "UZ", true, snap)
		if !errors.Is(err, ErrFormat) {
			t.Fatalf("consumeIPInfoASNDetails(%q) = %v, want ErrFormat", badNetblock, err)
		}
	}

	if err := ParseDBIPGeoCSV(strings.NewReader("0.0.0.0,255.255.255.255,UZ\n"), "UZ", NewSnapshot()); !errors.Is(err, ErrFormat) {
		t.Fatalf("ParseDBIPGeoCSV /0 range = %v, want ErrFormat", err)
	}
	for _, badIP2Loc := range []string{
		"0,4294967295,UZ,Uzbekistan\n",
		"200,100,UZ,Uzbekistan\n",
		"281478197936640,281473902969599,UZ,Uzbekistan\n",
		"281473902969344,281470681743359,UZ,Uzbekistan\n",
		"281470681743359,281470681743615,UZ,Uzbekistan\n",
		"0,562949953421311,UZ,Uzbekistan\n",
		"42540766411282592856903984951653826560,42540766411282592856903984951653826815,UZ,Uzbekistan\n" +
			"16777216,4294967296,UZ,Uzbekistan\n",
	} {
		if err := ParseIP2LocationCSV(strings.NewReader(badIP2Loc), "UZ", false, NewSnapshot()); !errors.Is(err, ErrFormat) {
			t.Fatalf("ParseIP2LocationCSV(%q) = %v, want ErrFormat", badIP2Loc, err)
		}
	}

	// Verify Scanner + boundedReadVerifier exact boundary and +1 byte overflow in parseIPInfoJSONLWithLimit.
	validLine := `{"network":"192.0.2.0/24","country":"UZ","asn":"AS64496"}` + "\n"
	if _, err := parseIPInfoJSONLWithLimit(strings.NewReader(validLine), "UZ", int64(len(validLine))); err != nil {
		t.Fatalf("parseIPInfoJSONLWithLimit exact boundary failed: %v", err)
	}
	if _, err := parseIPInfoJSONLWithLimit(strings.NewReader(validLine+" "), "UZ", int64(len(validLine))); !errors.Is(err, ErrFormat) {
		t.Fatalf("parseIPInfoJSONLWithLimit +1 overflow = %v, want ErrFormat", err)
	}
	oversizedBGPKIT := bytes.Repeat([]byte(" "), (16<<20)+1)
	if _, err := decodeBGPKITResponse(bytes.NewReader(oversizedBGPKIT), []string{"rrc00"}); !errors.Is(err, ErrDownload) {
		t.Fatalf("decodeBGPKITResponse oversized = %v, want ErrDownload", err)
	}

	verifyIPLocateEntitlementFallback(t)
	verifyReflectedSecretRedaction(t)
}

func verifyIPLocateEntitlementFallback(t *testing.T) {
	t.Helper()

	zipPayload := zipSingleCSV(t, "ip-to-country.csv",
		"network,continent_code,country_code,country_name\n192.0.2.0/24,AS,UZ,Uzbekistan\n")
	var fallbackHits atomic.Int32
	fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fallbackHits.Add(1)
		_, _ = w.Write(zipPayload)
	}))
	t.Cleanup(fallbackSrv.Close)

	var statusCode atomic.Int32
	statusCode.Store(http.StatusInternalServerError)
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(int(statusCode.Load()))
	}))
	t.Cleanup(authSrv.Close)

	cacheDir := t.TempDir()
	fetcher := NewFetcher(cacheDir, "", 5*time.Second, false, true)
	tok := mustToken(t, "iplocate_key_test")

	// Pre-populate open cache key and ensure an authenticated non-fallback call does not reuse it.
	fallback := fallbackSrv.URL + "/open.zip"
	spec := RequestSpec{URLOrPath: fallback, CacheKey: "iplocate-country", CacheTTL: time.Hour}
	parse := func(r io.Reader) error {
		return ParseIPLocateCountryCSV(r, "UZ", NewSnapshot())
	}
	if err := fetchIPLocateArchive(t.Context(), fetcher, spec, "", parse); err != nil {
		t.Fatalf("open cache warm failed: %v", err)
	}
	fallbackHits.Store(0)

	// HTTP 500 must fail closed without falling back to the open archive or open cache key.
	spec.URLOrPath = authSrv.URL + "/country.zip"
	spec.Token = tok
	err := fetchIPLocateArchive(t.Context(), fetcher, spec, fallback, parse)
	if err == nil || fallbackHits.Load() != 0 {
		t.Fatalf("HTTP 500 triggered open fallback (hits=%d, err=%v)", fallbackHits.Load(), err)
	}

	// HTTP 401/403 entitlement denial must invoke fallbackURL.
	statusCode.Store(http.StatusUnauthorized)
	err = fetchIPLocateArchive(t.Context(), fetcher, spec, fallback, parse)
	if err != nil || fallbackHits.Load() != 0 {
		t.Fatalf("HTTP 401 did not reuse open cache: %v", err)
	}
}

func verifyReflectedSecretRedaction(t *testing.T) {
	t.Helper()

	const reflectedSecret = "AbC+dEf/ipinfo_token_789=="
	reflections := []string{
		reflectedSecret,
		"AbC%2BdEf%2Fipinfo_token_789%3D%3D",
		"AbC%2bdEf%2fipinfo_token_789%3d%3d",
		"AbC%2BdEf%2fipinfo_token_789%3d%3D",
	}
	tok := mustToken(t, reflectedSecret)
	var reflectedVal atomic.Value
	reflectedVal.Store(reflectedSecret)
	var emptyBatch atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/batch" && emptyBatch.Load() {
			_, _ = w.Write([]byte(`{}`))

			return
		}
		val, _ := reflectedVal.Load().(string)
		_, _ = w.Write([]byte(`{"asn":"` + val + `","country":"UZ","prefixes":[]}`))
	}))
	t.Cleanup(srv.Close)

	fetcher := NewFetcher("", "", 5*time.Second, true, true)
	for _, sample := range reflections {
		reflectedVal.Store(sample)
		_, err := FetchIPInfoASNBatch(t.Context(), fetcher, IPInfoASNBatchConfig{
			Token:         tok,
			APIBaseURL:    srv.URL,
			TargetCountry: "UZ",
			ASNs:          []uint32{64496},
		})
		if !errors.Is(err, ErrFormat) ||
			strings.Contains(err.Error(), reflectedSecret) ||
			strings.Contains(strings.ToLower(err.Error()), "abc%2bdef") {
			t.Fatalf("expected ErrFormat with redacted secret (%q), got: %v", sample, err)
		}
	}

	// Empty HTTP 200 {} on multi-ASN /batch endpoint must fail closed with ErrFormat.
	emptyBatch.Store(true)
	_, batchErr := FetchIPInfoASNBatch(t.Context(), fetcher, IPInfoASNBatchConfig{
		Token:         tok,
		APIBaseURL:    srv.URL,
		TargetCountry: "UZ",
		ASNs:          []uint32{64496, 64497},
	})
	if !errors.Is(batchErr, ErrFormat) {
		t.Fatalf("expected ErrFormat on empty /batch JSON object, got: %v", batchErr)
	}
}

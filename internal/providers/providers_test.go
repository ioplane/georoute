package providers

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/ioplane/georoute/internal/ipintel"
	"github.com/ioplane/georoute/internal/provenance"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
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
	failingFetcher := NewFetcher("", "", 2*time.Second, true, true)
	_, err = FetchIPInfo(t.Context(), failingFetcher, IPInfoConfig{
		Token:         tok,
		URLOrPath:     api.URL + "/data/ipinfo_lite.csv.gz",
		TargetCountry: "UZ",
	})
	if err == nil || strings.Contains(err.Error(), secret) {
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

func TestRIRGeofeedMRTandASNCatalog(t *testing.T) {
	t.Parallel()

	rirData := "2|ripencc|20261226|4|19830705|20261226|+0000\n" +
		"ripencc|*|ipv4|*|73103|summary\n" +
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

	mrtStream := buildSyntheticMRTTableDumpV2(netip.MustParsePrefix("192.0.2.0/25"), 64496)
	mrtSnap, err := ParseMRTTableDumpV2(
		bytes.NewReader(mrtStream),
		"UZ",
		map[uint32]provenance.ProviderType{64496: provenance.ProviderISP},
	)
	if err != nil {
		t.Fatalf("ParseMRTTableDumpV2: %v", err)
	}
	if len(mrtSnap.DFZPrefixes) != 1 || len(mrtSnap.Observations) != 1 || mrtSnap.Observations[0].OriginASN != 64496 {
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
		ASNs:          []uint32{64496, 64497},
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

func buildSyntheticMRTTableDumpV2(p netip.Prefix, originASN uint32) []byte {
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

	// Subtype 1: PEER_INDEX_TABLE (collector ID 4B, view len 2B = 0, peer count 2B = 0)
	writeMRTRecord(mrtSubPeerIndexTable, make([]byte, 8))

	// Subtype 2: RIB_IPV4_UNICAST
	var rib bytes.Buffer
	_ = binary.Write(&rib, binary.BigEndian, uint32(1)) // sequence
	b4 := p.Addr().As4()
	octets := (p.Bits() + 7) / 8
	rib.WriteByte(byte(p.Bits()))
	rib.Write(b4[:octets])
	_ = binary.Write(&rib, binary.BigEndian, uint16(1)) // 1 RIB entry

	// BGP AS_PATH attribute: flags=0x40 (transitive), type=2, len=6 -> segType=2 (AS_SEQUENCE), count=1, ASN(4B)
	var attr bytes.Buffer
	attr.Write([]byte{0x40, bgpAttrTypeASPath, 6, asPathSegSequence, 1})
	_ = binary.Write(&attr, binary.BigEndian, originASN)

	_ = binary.Write(&rib, binary.BigEndian, uint16(0))          // peer index
	_ = binary.Write(&rib, binary.BigEndian, uint32(1700000000)) // originated time
	_ = binary.Write(&rib, binary.BigEndian, uint16(attr.Len()))
	rib.Write(attr.Bytes())

	writeMRTRecord(mrtSubRIBIPv4Unicast, rib.Bytes())

	return out.Bytes()
}

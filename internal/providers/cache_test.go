package providers

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/provenance"
	"github.com/ioplane/georoute/internal/sourcehttp"
)

func TestRIRSentinels(t *testing.T) {
	t.Parallel()
	const assigned = "ripencc|UZ|ipv4|192.0.2.0|256|20200101|assigned\n"
	const good = "2.3|ripencc|20200101|4|20200101|20200101|+0000\n" +
		"ripencc|*|ipv4|*|2|summary\n" +
		"ripencc||ipv6|*|1|summary\n" +
		"ripencc|*|asn|*|1||summary\n" +
		"ripencc||ipv4|198.51.100.0|256||available|\n" +
		"ripencc||ipv6|2001:db8::|32|00000000|reserved|\n" +
		"ripencc||asn|64496|1|0000/00/00|reserved|\n" + assigned
	snap, err := ParseRIRDelegated(strings.NewReader(good), "UZ")
	if err != nil || len(snap.Observations) != 1 || len(snap.ASNs) != 0 {
		t.Fatalf("sentinel rows: %+v, %v", snap, err)
	}
	for _, row := range []string{
		"ripencc|INVALID|ipv4|198.51.100.0|256|20200101|assigned",
		"ripencc|UZ|ipv4|198.51.100.0|256|broken|assigned",
		"ripencc|*|ipv4|198.51.100.0|256|20200101|assigned",
		"ripencc||ipv4|broken|256||available|",
		"ripencc||ipv6|2001:db8::|broken||reserved|",
		"ripencc||asn|64496|0||reserved|",
		"ripencc|*|broken|*|1|summary",
		"ripencc|*|ipv4|*|broken|summary",
		"2|ripencc|20200101|broken|20200101|20200101|+0000",
	} {
		got, parseErr := ParseRIRDelegated(strings.NewReader(assigned+row), "UZ")
		if !errors.Is(parseErr, ErrFormat) || got != nil {
			t.Fatalf("accepted %q: %+v, %v", row, got, parseErr)
		}
	}
}

func TestRIRRejectedCountsPreserveCache(t *testing.T) {
	t.Parallel()
	const (
		row         = "ripencc|UZ|ipv4|192.0.2.0|256|20200101|assigned\n"
		summary     = "ripencc|*|ipv4|*|1|summary"
		versionLine = "2|RIPENCC|20200101|1|20200101|20200102|+0000\n"
	)
	good := []byte(versionLine + summary + "\n" + row)
	for _, bad := range []string{
		"2|ripencc|20200101|1|20200102|20200101|+0000\n" + summary + "\n" + row,
		versionLine + "arin|*|ipv4|*|1|summary\n" + row,
		versionLine + summary + "\narin|UZ|ipv4|192.0.2.0|256|20200101|assigned\n",
		summary + "\n" + versionLine + row,
	} {
		verifyRejectedRefresh(t, "rir", good, []byte(bad))
	}
	for _, offset := range []string{"+0200", "-0500"} {
		header := "2|ripencc|20200101|1|20200101|20200101|" + offset + "\n"
		if _, err := ParseRIRDelegated(strings.NewReader(header+summary+"\n"+row), "UZ"); err != nil {
			t.Fatalf("valid UTC offset %s: %v", offset, err)
		}
	}
	for _, metadata := range []string{
		"2|ripencc|20200101|1|20200101|20200101|broken\n" + summary,
		"2|ripencc|20200101|1|20200101|20200101|+0160\n" + summary,
		"2|ripencc|20200101|2|20200101|20200101|-0500\n" + summary,
		"2|ripencc|20200101|1||20200101|+0000\n" + summary,
		"2|ripencc|20200101|1|20200101||+0000\n" + summary,
		"2|ripencc|20200101|1|00000000|20200101|+0000\n" + summary,
		"2|ripencc|20200101|1|20200101|20200230|+0000\n" + summary,
		"2|ripencc|20200101|1|20200101|20200101|+0000",
		"2.3|ripencc|20200101|2|20200101|20200101|+0000\n" + summary + "\nripencc||asn|64496|1||reserved|",
		"ripencc|*|ipv4|*|0|summary",
		"ripencc|*|ipv4|*|0|summary\nripencc|*|ipv4|*|1|summary",
		"ripencc|*|ipv6|*|1|summary",
		"ripencc|*|asn|*|1||summary",
	} {
		verifyRejectedRefresh(t, "rir", []byte(row), []byte(metadata+"\n"+row))
	}
}

func TestCountrySentinels(t *testing.T) {
	t.Parallel()
	db := NewSnapshot()
	err := ParseDBIPGeoCSV(strings.NewReader("192.0.2.0,192.0.2.255,ZZ\n198.51.100.0,198.51.100.255,UZ\n"), "UZ", db)
	if err != nil || len(db.Observations) != 1 {
		t.Fatalf("DB-IP: %+v, %v", db, err)
	}
	loc := NewSnapshot()
	err = ParseIPLocateCountryCSV(strings.NewReader("192.0.2.0/24,AS,-\n198.51.100.0/24,AS,UZ\n"), "UZ", loc)
	if err != nil || len(loc.Observations) != 1 {
		t.Fatalf("IPLocate: %+v, %v", loc, err)
	}
	proxy := NewSnapshot()
	rows := "3221225984,3221226239,VPN,-,Unknown\n3325256704,3325256959,VPN,UZ,Example\n"
	err = ParseIP2LocationCSV(strings.NewReader(rows), "UZ", true, proxy)
	if err != nil || len(proxy.Observations) != 1 {
		t.Fatalf("IP2Proxy: %+v, %v", proxy, err)
	}
}

func TestIP2ProxyColumns(t *testing.T) {
	t.Parallel()
	for code, want := range map[string]int{
		"PX1LITEIPV6": 4, "PX2": 5, "PX3LITE": 7, "PX7IPV6": 12,
		"PX10": 14, "PX12LITEIPV6": 16, "proxy.csv": 0,
	} {
		if got, err := ip2ProxySchema(code); err != nil || got.columns != want {
			t.Fatalf("%s: got %d columns, want %d, err=%v", code, got.columns, want, err)
		}
	}
	if _, err := ip2ProxySchema("PX13LITEIPV6"); !errors.Is(err, ErrConfig) {
		t.Fatalf("unknown product: %v", err)
	}
}

func TestIP2ProxyProductTypes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		code string
		kind string
		want bool
	}{
		{"PX2LITEIPV6", "PUB", true},
		{"px12liteipv4", "TOR", true},
		{"PX12LITE", "WEB", true},
		{"PX12LITE", "DCH", false},
		{"PX12LITE", "AIC", false},
		{"PX2", "DCH", true},
		{"PX9", "RES", false},
		{"PX10", "RES", true},
		{"PX10", "CPN", false},
		{"PX11", "EPN", true},
		{"PX11", "AIC", false},
		{"PX12", "AIC", true},
		{"proxy.csv", "AIC", false},
		{"proxy.csv", "BAD", false},
	} {
		schema, err := ip2ProxySchema(tc.code)
		if err != nil || schema.allowsProxyType(tc.kind, schema.columns) != tc.want {
			t.Fatalf("%s %s: want allowed=%t, err=%v", tc.code, tc.kind, tc.want, err)
		}
	}
	const span = "3221225984,3221226239,"
	px12 := span + "AIC,UZ,Example" + strings.Repeat(",", 11) + "\n"
	if err := ParseIP2LocationCSV(strings.NewReader(px12), "UZ", true, NewSnapshot()); err != nil {
		t.Fatal(err)
	}
	verifyRejectedRefresh(t, "proxy-invalid.csv", []byte(span+"VPN,UZ,Example\n"), []byte(span+"AIC,UZ,Example\n"))
	verifyRejectedRefresh(t, "PX2LITEIPV6",
		zipSingleCSV(t, "px.csv", span+"PUB,UZ,Example\n"),
		zipSingleCSV(t, "px.csv", span+"AIC,UZ,Example\n"))
}

func TestASNCatalogCountry(t *testing.T) {
	t.Parallel()
	const (
		csv     = "asn,country\n64496,UZ\n"
		first   = "64496,uz,isp,Example ISP,example.org\n"
		invalid = "64497,INVALID,vpn,Example VPN,example.org\n"
	)
	verifyRejectedRefresh(t, "asn.csv", []byte(first), []byte(first+invalid))
	verifyRejectedRefresh(t, "asn.csv", []byte(first), []byte(invalid+first))
	verifyRejectedRefresh(t, "asn.csv", []byte(first), []byte(first+"64497,UZ,vpn\n"))
	verifyRejectedRefresh(t, "asn.csv", []byte(csv), []byte(csv+"64497,U\u017f\n"))
	verifyRejectedRefresh(t, "asn.csv", []byte(first), []byte("64496,U\u017f,isp,Example ISP,example.org\n"))
	verifyRejectedRefresh(t, "asn.json", []byte(`[{"asn":64496,"country":"UZ"}]`),
		[]byte(`[{"asn":64496,"country":"U\u017f"}]`))
	verifyRejectedRefresh(t, "asn.csv", []byte(csv), []byte(csv+"64497,INVALID\n"))
	verifyRejectedRefresh(t, "asn.json", []byte(`[{"asn":64496,"country":"UZ"}]`),
		[]byte(`[{"asn":64496,"country":"UZ"},{"asn":64497,"country":"INVALID"}]`))
	for _, cc := range []string{"", "-", "ZZ"} {
		snap, err := ParseASNCatalogJSON(strings.NewReader(`[{"asn":64496,"country":"` + cc + `"}]`))
		if err != nil || len(snap.ASNs) != 1 || snap.ASNs[64496].Country != "" {
			t.Fatalf("JSON country %q: %+v, %v", cc, snap, err)
		}
		snap, err = ParseASNCatalogCSV(strings.NewReader("asn,country\n64496," + cc + "\n"))
		if err != nil || len(snap.ASNs) != 1 || snap.ASNs[64496].Country != "" {
			t.Fatalf("CSV country %q: %+v, %v", cc, snap, err)
		}
	}
}

func TestHeaderlessFourColumnCatalog(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		row     string
		country string
	}{
		{"64496,UZ,isp,Example ISP", "UZ"},
		{"64496,UZ,,Example ISP", "UZ"},
		{"64496,,isp,Example ISP", ""},
		{"64496,-,isp,Example ISP", ""},
		{"64496,ZZ,isp,Example ISP", ""},
	} {
		snap, err := ParseASNCatalogCSV(strings.NewReader(tc.row))
		if err != nil {
			t.Fatal(err)
		}
		meta := snap.ASNs[64496]
		if meta.Country != tc.country || meta.Provider != provenance.ProviderISP || meta.Org != "Example ISP" {
			t.Fatalf("%q: unexpected metadata: %+v", tc.row, meta)
		}
	}
	for _, row := range []string{"64496,INVALID,isp,Example ISP", "64496,OT,isp,Example ISP"} {
		snap, err := ParseASNCatalogCSV(strings.NewReader(row))
		if !errors.Is(err, ErrFormat) || snap != nil {
			t.Fatalf("%q: got %+v, %v, want nil, ErrFormat", row, snap, err)
		}
	}
}

func TestCatalogKeepsOrganizationColumn(t *testing.T) {
	t.Parallel()
	const (
		bt      = "64496,BT,isp\n"
		example = "64497,Example,isp\n"
	)
	for _, rows := range []string{
		bt + example, example + bt,
		"asn,org,category,domain\n64496,BT,isp,bt.example\n64497,Example,isp,example.org\n",
	} {
		snap, err := ParseASNCatalogCSV(strings.NewReader(rows))
		if err != nil {
			t.Fatal(err)
		}
		a, b := snap.ASNs[64496], snap.ASNs[64497]
		if a.Org != "BT" || b.Org != "Example" || a.Country != "" || b.Country != "" {
			t.Fatalf("unexpected organizations for %q: %+v", rows, snap.ASNs)
		}
	}
}

func TestIPInfoInvalidEntryDiscardsASN(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"", " ", "bad", "192.0.2.1/24"} {
		snap := NewSnapshot()
		details := IPInfoASNDetails{
			ASN:       "AS64496",
			Country:   "UZ",
			Prefixes:  []IPInfoASNPrefix{{Netblock: "192.0.2.0/24"}},
			Prefixes6: []IPInfoASNPrefix{{Netblock: raw}},
		}
		err := consumeIPInfoASNDetails(details, "UZ", false, snap)
		if !errors.Is(err, ErrFormat) || len(snap.ASNs) != 0 || len(snap.Observations) != 0 {
			t.Fatalf("partial ASN after %q: %+v, %v", raw, snap, err)
		}
	}
}

func TestIPInfoRejectsMalformedCountry(t *testing.T) {
	t.Parallel()
	const (
		network = `{"network":"192.0.2.0/24","asn":"AS64496","country":"UZ"}`
		csv     = "network,asn,country_code\n192.0.2.0/24,AS64496,UZ\n"
	)
	verifyRejectedRefresh(t, "info.csv", []byte(csv), []byte(csv+"198.51.100.0/24,AS64497,INVALID\n"))
	for _, bad := range []string{
		`{"network":"192.0.2.0/24","asn":"AS64496","country_code":"INVALID"}`,
		`{"asn":"AS64496","country":"INVALID","prefixes":[{"netblock":"192.0.2.0/24","country":"UZ"}]}`,
		`{"asn":"AS64496","country":"UZ","prefixes":[{"netblock":"192.0.2.0/24","country":"INVALID"}]}`,
	} {
		verifyRejectedRefresh(t, "info.jsonl", []byte(network), []byte(bad))
	}

	snap := NewSnapshot()
	details := IPInfoASNDetails{
		ASN:     "AS64496",
		Country: "UZ",
		Prefixes: []IPInfoASNPrefix{
			{Netblock: "192.0.2.0/24"},
			{Netblock: "198.51.100.0/24", Country: "INVALID", RPKIStatus: "invalid:origin"},
		},
	}
	err := consumeIPInfoASNDetails(details, "UZ", true, snap)
	if !errors.Is(err, ErrFormat) || len(snap.ASNs) != 0 || len(snap.Observations) != 0 {
		t.Fatalf("invalid country produced %+v, %v", snap, err)
	}
}

func TestIPInfoReflectedNetblockSecrets(t *testing.T) {
	t.Parallel()
	const (
		bearer = "confidential-bearer"
		secret = "confidential+query/value"
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get(authorizationHeader)
		query := r.URL.Query().Get("key")
		if auth != "Bearer "+bearer || query != secret || r.URL.Path != "/AS64496/json" {
			t.Error("missing credentials or incorrect API path")
		}
		body := `{"asn":"AS64496","prefixes":[{"netblock":"` + auth + " " + query + `"}]}`
		if _, err := io.WriteString(w, body); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	cfg := IPInfoASNBatchConfig{
		Token:      mustToken(t, bearer),
		APIBaseURL: srv.URL + "?key=" + url.QueryEscape(secret),
		ASNs:       []uint32{64496},
	}
	snap, err := FetchIPInfoASNBatch(t.Context(), NewFetcher("", "", time.Second, true, true), cfg)
	if !errors.Is(err, ErrFormat) || snap != nil {
		t.Fatal("expected a rejected netblock")
	}
	checkNoSecret(t, err)
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).ErrorContext(t.Context(), "fetch failed", "err", err)
	if !strings.Contains(logs.String(), "fetch failed") || strings.Contains(logs.String(), "confidential") {
		t.Fatal("missing or unsafe API error log")
	}
}

func TestMRTIndexEntryLengths(t *testing.T) {
	t.Parallel()
	body := []byte{192, 0, 2, 1, 0, 1, 'v', 0, 4}
	for kind, size := range []int{11, 23, 13, 25} {
		entry := make([]byte, size)
		entry[0] = byte(kind)
		body = append(body, entry...)
	}
	if count, err := validatePeerIndexTable(body); err != nil || count != 4 {
		t.Fatalf("peer count = %d, err = %v", count, err)
	}
	reserved := bytes.Clone(body)
	reserved[9] = 4
	for _, bad := range [][]byte{body[:8], body[:len(body)-1], append(bytes.Clone(body), 0), reserved} {
		if _, err := validatePeerIndexTable(bad); !errors.Is(err, ErrFormat) {
			t.Fatalf("accepted invalid peer table: %v", err)
		}
	}
}

func TestCSVSchemaConsistency(t *testing.T) {
	t.Parallel()
	const (
		span    = "192.0.2.0,192.0.2.255,"
		asn     = span + "64496,Example\n"
		country = span + "UZ\n"
		city    = span + "AS,UZ,Region,City,0,0\n"
		ipRange = "3221225984,3221226239,"
		px1     = ipRange + "UZ,Example\n"
		px2     = ipRange + "VPN,UZ,Example\n"
		px3     = ipRange + "TOR,UZ,Example,Region,City\n"
	)
	verifyRejectedRefresh(t, "dbip", []byte(asn), []byte(asn+span+"64497,Example,extra\n"))
	for _, bad := range []string{
		span + "AS,UZ,Region,City\n", span + "AS,UZ,Region,City,0\n",
		span + "AS,UZ,Region,City,0,0,extra\n", city + country, country + city,
	} {
		verifyRejectedRefresh(t, "country.csv", []byte(city), []byte(bad))
	}
	for _, bad := range []string{
		ipRange + "UZ,INVALID,Example\n", ipRange + "UZ,UZ,Example\n",
		ipRange + "BAD,UZ,Example\n", ipRange + "VPN,INVALID,Example\n",
		ipRange + "VPN,UZ,Example,Region\n", px1 + px2, px2 + px3, px3 + px1,
	} {
		verifyRejectedRefresh(t, "proxy-invalid.csv", []byte(px3), []byte(bad))
	}
}

func TestRejectMixedIP2Location(t *testing.T) {
	t.Parallel()
	const (
		v4 = "3221225984,3221226239,"
		v6 = "42540766411282592856903984951653826560,42540766411282592856903984951653826815,"
	)
	for _, country := range []string{"UZ", "DE", "-", "ZZ", ""} {
		for _, rows := range []string{
			v4 + country + ",Example\n" + v6 + "UZ,Example\n",
			v6 + "UZ,Example\n" + v4 + country + ",Example\n",
			v6 + country + ",Example\n" + v4 + "UZ,Example\n",
			v4 + "UZ,Example\n" + v6 + country + ",Example\n",
		} {
			snap := NewSnapshot()
			err := ParseIP2LocationCSV(strings.NewReader(rows), "UZ", false, snap)
			if !errors.Is(err, ErrFormat) || len(snap.Observations) != 0 {
				t.Fatalf("mixed stream %q: %v", rows, err)
			}
		}
	}
}

func TestCacheRejectsInvalidRefresh(t *testing.T) {
	t.Parallel()
	const (
		csv = "network,country_code\n192.0.2.0/24,UZ\n"
		geo = "192.0.2.0/24,UZ\n"
		db  = "3221225984,3221226239,UZ,Example\n"
		rir = "ripencc|UZ|ipv4|192.0.2.0|256|20200101|assigned\n"
	)
	gz := gzipBytes(t, csv)
	archive := zipSingleCSV(t, "db.csv", db)
	mixed := db + "42540766411282592856903984951653826560,42540766411282592856903984951653826815,-,Example\n"
	rib := buildMRTEntries(netip.MustParsePrefix("192.0.2.0/24"), mrtASPath(64496))
	truncatedPeers := bytes.Clone(rib)
	truncatedPeers[mrtHeaderLen+minPeerIndexTableBytes-1] = 2
	const (
		netblock = `{"asn":"AS64496","country":"UZ","prefixes":[{"netblock":"192.0.2.0/24"}]}`
		locate   = "192.0.2.0/24,AS,UZ\n"
		country  = "192.0.2.0,192.0.2.255,UZ\n"
		locASN   = "192.0.2.0/24,64496,UZ,,Example\n"
	)
	for _, tc := range []struct {
		name string
		good []byte
		bad  []byte
	}{
		{"geo", []byte(geo), []byte("<html>quota</html>")},
		{"info.csv", []byte(csv), []byte("network,country_code\n")},
		{"info.gz", gz, gz[:len(gz)-1]},
		{"info.jsonl", []byte(`{"network":"192.0.2.0/24","country":"UZ"}`), []byte("\n")},
		{"db.zip", archive, archive[:len(archive)-1]},
		{"mixed.zip", archive, zipSingleCSV(t, "db.csv", mixed)},
		{"unsafe.zip", archive, extraZipEntry(t, db, "../notes.txt")},
		{"duplicate.zip", archive, extraZipEntry(t, db, "extra.csv")},
		{"proxy.zip", archive, zipSingleCSV(t, "db.csv", "bad,bad,UZ,Example\n")},
		{"PX2LITEIPV6", zipSingleCSV(t, "px.csv", "3221225984,3221226239,PUB,UZ,Example\n"), archive},
		{"signed.zip", archive, zipSingleCSV(t, "db.csv", "+"+db)},
		{"locate.zip", zipSingleCSV(t, "a.csv", "192.0.2.0/24,AS,UZ\n"), []byte("<html>quota</html>")},
		{"locate-asn.csv", []byte("192.0.2.0/24,64496,UZ,,Example\n"), []byte("bad,64496,UZ,,Example\n")},
		{"country.csv", []byte("192.0.2.0,192.0.2.255,UZ\n"), []byte("bad,bad,ZZ\n")},
		{"asn.csv", []byte("64496,Example\n"), []byte("asn,org\n")},
		{"dbip", []byte("192.0.2.0,192.0.2.255,64496,Example\n"), []byte("bad,bad,64496,Example\n")},
		{"rir", []byte(rir), []byte(rir + "broken\n")},
		{"rir-empty", []byte(rir), []byte("# empty\n")},
		{"vrp", []byte(`{"roas":[{"asn":"AS64496","prefix":"192.0.2.0/24","maxLength":25}]}`), []byte(`{"roas":[]}`)},
		{"rib", rib, rib[:len(rib)-1]},
		{"peers", rib, truncatedPeers},
		{"rir-invalid", []byte(rir), []byte(rir + "ripencc|INVALID|ipv4|broken|broken|20200101|assigned\n")},
		{"empty-prefix.jsonl", []byte(netblock), []byte(`{"asn":"AS64496","country":"UZ","prefixes":[{}]}`)},
		{"bad-prefix.jsonl", []byte(netblock), []byte(strings.Replace(netblock, "192.0.2.0/24", "broken", 1))},
		{"db-invalid.csv", []byte(country), []byte(country + "198.51.100.0,198.51.100.255,INVALID\n")},
		{"loc-invalid.csv", []byte(locate), []byte(locate + "198.51.100.0/24,AS,INVALID\n")},
		{"asn-invalid.csv", []byte(locASN), []byte(locASN + "198.51.100.0/24,64497,INVALID,,Example\n")},
		{"proxy-invalid.csv", []byte(db), []byte(db + "3325256704,3325256959,VPN,INVALID,Example\n")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			verifyRejectedRefresh(t, tc.name, tc.good, tc.bad)
		})
	}
}

func extraZipEntry(t *testing.T, db, name string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, entry := range []string{"db.csv", name} {
		w, err := zw.Create(entry)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(db)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

func verifyRejectedRefresh(t *testing.T, name string, good, bad []byte) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		data := good
		if hits.Add(1) > 1 {
			data = bad
		}
		if _, err := w.Write(data); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	f := NewFetcher(dir, "", time.Second, false, true)
	src := srv.URL + "/" + name + "?password=confidential"
	if err := fetchFixture(t, f, name, src, time.Hour); err != nil {
		t.Fatal(err)
	}
	before := cacheFiles(t, dir)
	if err := fetchFixture(t, f, name, src, time.Nanosecond); err == nil || strings.Contains(err.Error(), "confidential") {
		t.Fatalf("invalid refresh: %v", err)
	}
	assertCacheUnchanged(t, dir, before)
	f.DryRun = true
	if err := fetchFixture(t, f, name, src, time.Hour); err != nil || hits.Load() != 2 {
		t.Fatalf("lost valid cache: hits=%d err=%v", hits.Load(), err)
	}
}

func assertCacheUnchanged(t *testing.T, dir string, before map[string]os.FileInfo) {
	t.Helper()
	after := cacheFilesCount(t, dir, len(before))
	for path, info := range before {
		if after[path] == nil || !os.SameFile(info, after[path]) || !info.ModTime().Equal(after[path].ModTime()) {
			t.Fatalf("changed cache entry %s", path)
		}
	}
}

func cacheFiles(t *testing.T, dir string) map[string]os.FileInfo {
	t.Helper()

	return cacheFilesCount(t, dir, 3)
}

func cacheFilesCount(t *testing.T, dir string, count int) map[string]os.FileInfo {
	t.Helper()
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != count || files[0].Name() != CacheLockName {
		t.Fatalf("cache files: %v, err=%v", files, err)
	}
	out := make(map[string]os.FileInfo)
	for _, file := range files {
		info, statErr := file.Info()
		if statErr != nil || strings.Contains(file.Name(), "confidential") ||
			(file.Name() != CacheLockName && info.Mode() != cacheFileMode) {
			t.Fatalf("unsafe cache entry %s: %v", file.Name(), statErr)
		}
		out[filepath.Join(dir, file.Name())] = info
	}

	return out
}

func fetchFixture(t *testing.T, f *Fetcher, name, src string, ttl time.Duration) error {
	t.Helper()
	ctx := t.Context()
	var err error
	switch name {
	case "geo":
		_, err = FetchGeofeeds(ctx, f, GeofeedConfig{Sources: []string{src}, CacheTTL: ttl})
	case "db.zip", "mixed.zip", "unsafe.zip", "duplicate.zip", "signed.zip":
		_, err = FetchIP2Location(ctx, f, IP2LocationConfig{DBFileOrCode: src, CacheTTL: ttl})
	case "proxy.zip", "proxy-invalid.csv":
		_, err = FetchIP2Location(ctx, f, IP2LocationConfig{PXFileOrCode: src, CacheTTL: ttl})
	case "PX2LITEIPV6":
		_, err = FetchIP2Location(ctx, f, IP2LocationConfig{
			DownloadURL: src, PXFileOrCode: name, Token: mustToken(t, "confidential"), CacheTTL: ttl,
		})
	case "locate.zip", "loc-invalid.csv":
		_, err = FetchIPLocate(ctx, f, IPLocateConfig{CountryURLPath: src, CacheTTL: ttl})
	case "locate-asn.csv", "asn-invalid.csv":
		err = loadIPLocateASNArchive(ctx, f, src, nil, false, ttl, false, NewSnapshot())
	case "country.csv", "db-invalid.csv":
		spec := RequestSpec{URLOrPath: src, CacheKey: "dbip-country", CacheTTL: ttl}
		err = loadDBIP(ctx, f, spec, "", time.Time{}, func(r io.Reader) error {
			return ParseDBIPGeoCSV(r, "UZ", NewSnapshot())
		})
	case "asn.csv", "asn.json":
		_, err = FetchASNCatalog(ctx, f, src, ttl)
	case "dbip":
		spec := RequestSpec{URLOrPath: src, CacheKey: "dbip-asn", CacheTTL: ttl}
		err = loadDBIP(ctx, f, spec, "", time.Time{}, func(r io.Reader) error {
			return ParseDBIPASNCSV(r, NewSnapshot())
		})
	case "rir", "rir-empty", "rir-invalid":
		_, err = FetchRIR(ctx, f, RIRConfig{URLsOrPaths: []string{src}, CacheTTL: ttl})
	case "vrp":
		_, err = FetchVRPTable(ctx, f, src, ttl)
	case "rib", "peers":
		_, err = FetchMRT(ctx, f, MRTConfig{Sources: []string{src}, CacheTTL: ttl})
	default:
		_, err = FetchIPInfo(ctx, f, IPInfoConfig{URLOrPath: src, CacheTTL: ttl})
	}

	return err
}

func TestIPInfoQueryAuthCache(t *testing.T) {
	t.Parallel()
	const secret = "confidential"
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get(authorizationHeader)
		token := r.URL.Query().Get("token")
		switch hits.Add(1) {
		case 1:
			if auth != "Bearer "+secret || token != "" {
				t.Error("expected bearer authentication first")
			}
			w.WriteHeader(http.StatusUnauthorized)
		case 2:
			if auth != "" || token != secret {
				t.Error("expected query authentication after 401")
			}
			if _, err := io.WriteString(w, "network,country_code\n192.0.2.0/24,UZ\n"); err != nil {
				t.Errorf("response: %v", err)
			}
		default:
			t.Error("unexpected request after cache publication")
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	f := NewFetcher(dir, "", time.Second, false, true)
	cfg := IPInfoConfig{URLOrPath: srv.URL + "/info.csv?edition=lite", Token: mustToken(t, secret)}
	if _, err := FetchIPInfo(t.Context(), f, cfg); err != nil || hits.Load() != 2 {
		t.Fatalf("populate query cache: hits=%d err=%v", hits.Load(), err)
	}
	before := cacheFiles(t, dir)
	dirBefore, statErr := os.Stat(dir)
	if statErr != nil {
		t.Fatal(statErr)
	}
	for _, dryRun := range []bool{true, false} {
		f.DryRun = dryRun
		snap, err := FetchIPInfo(t.Context(), f, cfg)
		if err != nil || len(snap.Observations) != 1 || hits.Load() != 2 {
			t.Fatalf("dry-run=%t: hits=%d err=%v", dryRun, hits.Load(), err)
		}
	}
	f.DryRun = true
	cfg.Token = mustToken(t, "rotated")
	if _, err := FetchIPInfo(t.Context(), f, cfg); !errors.Is(err, ErrDownload) || hits.Load() != 2 {
		t.Fatalf("rotated token: hits=%d err=%v", hits.Load(), err)
	}
	assertCacheUnchanged(t, dir, before)
	dirAfter, statErr := os.Stat(dir)
	if statErr != nil || !dirAfter.ModTime().Equal(dirBefore.ModTime()) {
		t.Fatalf("cache directory changed: %v", statErr)
	}
	cfg.Token = mustToken(t, secret)
	cfg.CacheTTL = time.Nanosecond
	if _, err := FetchIPInfo(t.Context(), f, cfg); !errors.Is(err, ErrDownload) || hits.Load() != 2 {
		t.Fatalf("stale query cache: hits=%d err=%v", hits.Load(), err)
	}
}

func TestCacheIdentity(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	key := func(src string, spec RequestSpec) string {
		t.Helper()
		u, err := url.Parse(src)
		if err != nil {
			t.Fatal(err)
		}
		path, err := requestPath(dir, u, spec)
		if err != nil || strings.Contains(path, "confidential") || strings.Contains(path, "rotated") {
			t.Fatalf("unsafe key %q: %v", path, err)
		}

		return path
	}
	const src = "https://example.org/feed"
	spec := RequestSpec{CacheKey: "ip2location"}
	got := key(src+"?file=DB1&token=confidential", spec)
	if got != key("https://EXAMPLE.org:443/feed?token=confidential&file=DB1#ignored", spec) {
		t.Fatal("canonicalization changed identity")
	}
	for _, other := range []string{
		key(src+"?file=DB1&token=rotated", spec),
		key(src+"?file=DB2&token=confidential", spec),
		key(src+"?file=DB1&token=confidential", RequestSpec{CacheKey: "ip2proxy"}),
		key(src+"?file=DB1", spec),
		key(src+"/other?file=DB1&token=confidential", spec),
		key(src+"?file=DB1&token=confidential&feed=two", spec),
	} {
		if got == other {
			t.Fatal("distinct requests share a cache key")
		}
	}
	bearer := func(secret string) string {
		return key(src, RequestSpec{CacheKey: "ipinfo", Token: mustToken(t, secret), BearerAuth: true})
	}
	header := func(name, secret string) string {
		return key(src, RequestSpec{CacheKey: "ipinfo", Headers: map[string]string{name: "Bearer " + secret}})
	}
	if bearer("confidential") == bearer("rotated") ||
		header("authorization", "confidential") == header("Authorization", "rotated") ||
		header("authorization", "confidential") != header("Authorization", "confidential") ||
		key("https://user:confidential@example.org/feed", spec) == key("https://user:rotated@example.org/feed", spec) {
		t.Fatal("credential scope mismatch")
	}
	if key(src, RequestSpec{CacheKey: "iplocate-country", BearerAuth: true}) ==
		key(src, RequestSpec{CacheKey: "iplocate-country"}) {
		t.Fatal("authenticated and open archives share a key")
	}
}

func TestCacheRejectsUnavailableCredentials(t *testing.T) {
	t.Parallel()
	u, err := url.Parse("https://example.org/feed")
	if err != nil {
		t.Fatal(err)
	}
	tok := mustToken(t, "confidential")
	tok.Zero()
	for _, spec := range []RequestSpec{
		{Token: tok, BearerAuth: true},
		{Headers: map[string]string{"authorization": "confidential", "Authorization": "rotated"}},
	} {
		path, keyErr := requestPath(t.TempDir(), u, spec)
		if !errors.Is(keyErr, ErrConfig) || path != "" {
			t.Fatal("ambiguous credentials produced a cache key")
		}
		checkNoSecret(t, keyErr)
	}
}

func TestCacheRejectsCorruptionAndForbiddenOrigins(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"content", "reference", "checksum", "future", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if _, err := w.Write([]byte("192.0.2.0/24,UZ\n")); err != nil {
					t.Errorf("write: %v", err)
				}
			}))
			t.Cleanup(srv.Close)
			dir := t.TempDir()
			f := NewFetcher(dir, "", time.Second, false, true)
			spec := RequestSpec{URLOrPath: srv.URL, CacheKey: "geo", CacheTTL: time.Hour}
			requireOpenFailure(t, f, spec, ErrConfig)
			requireEmptyDir(t, dir)
			spec.Validate = validateFixture
			blob, cleanup, err := f.Open(t.Context(), spec)
			if err != nil {
				t.Fatal(err)
			}
			if cleanupErr := cleanup(); cleanupErr != nil {
				t.Fatal(cleanupErr)
			}
			f.DryRun = true
			f.AllowInsecureLoopback = false
			requireOpenFailure(t, f, spec, ErrConfig)
			f.AllowInsecureLoopback = true
			ref := cacheRef(t, dir)
			want := ErrFormat
			switch kind {
			case "content":
				err = os.WriteFile(blob, []byte("192.0.2.0/24,DE\n"), cacheFileMode)
			case "reference":
				err = os.WriteFile(ref, []byte("bad"), cacheFileMode)
			case "checksum":
				err = os.WriteFile(ref, make([]byte, cacheRecordSize), cacheFileMode)
			case "future":
				future := time.Now().Add(time.Hour)
				err = os.Chtimes(ref, future, future)
			case "symlink":
				if moveErr := os.Rename(blob, blob+".saved"); moveErr != nil {
					t.Fatal(moveErr)
				}
				err = os.Symlink(blob+".saved", blob)
				want = ErrDownload
			}
			if err != nil {
				t.Fatal(err)
			}
			requireOpenFailure(t, f, spec, want)
		})
	}
}

func TestVRPCacheInterval(t *testing.T) {
	t.Parallel()
	const payload = `{"roas":[{"asn":"AS64496","prefix":"192.0.2.0/24","maxLength":25}]}`
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if _, err := w.Write([]byte(payload)); err != nil {
			t.Errorf("write: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	f := NewFetcher(t.TempDir(), "", time.Second, false, true)
	for _, tc := range []struct {
		age  time.Duration
		want int32
	}{
		{0, 1},
		{14 * time.Minute, 1},
		{15 * time.Minute, 2},
	} {
		if tc.age != 0 {
			mod := time.Now().Add(-tc.age)
			if err := os.Chtimes(cacheRef(t, f.CacheDir), mod, mod); err != nil {
				t.Fatal(err)
			}
		}
		table, err := FetchVRPTable(t.Context(), f, srv.URL, 0)
		if err != nil || table.Len() != 1 || hits.Load() != tc.want {
			t.Fatalf("age=%s hits=%d err=%v", tc.age, hits.Load(), err)
		}
	}
}

func TestConcurrentRefreshAndRead(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		body := "192.0.2.0/24,UZ\n"
		if hits.Add(1)%2 == 0 {
			body = "198.51.100.0/24,UZ\n"
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Errorf("write: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	writer := NewFetcher(dir, "", 5*time.Second, false, true)
	reader := NewFetcher(dir, "", 5*time.Second, true, true)
	fetch := func(f *Fetcher, ttl time.Duration) {
		snap, err := FetchGeofeeds(t.Context(), f, GeofeedConfig{Sources: []string{srv.URL}, CacheTTL: ttl})
		if err != nil || len(snap.Observations) != 1 {
			t.Errorf("partial snapshot: %v, err=%v", snap, err)
		}
	}
	fetch(writer, time.Hour)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 5 {
				fetch(writer, time.Nanosecond)
				fetch(reader, time.Hour)
			}
		})
	}
	wg.Wait()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 4 || entries[0].Name() != CacheLockName {
		t.Fatalf("expected two blobs, one reference and one lock: %v, err=%v", entries, err)
	}
}

func TestCacheRejectsCredentialURLsAndCanceledPublication(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write([]byte("confidential")); err != nil {
			t.Errorf("write: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	f := NewFetcher(dir, "", time.Second, false, true)
	for _, src := range []string{
		strings.Replace(srv.URL, "://", "://user:confidential@", 1),
		srv.URL + "?token=confidential%zz",
		"https://%zz?key=confidential",
		"https:/example.org/feed?token=confidential",
		"https:/user:confidential@example.org/feed",
		"feed?token=confidential",
	} {
		_, err := FetchGeofeeds(t.Context(), f, GeofeedConfig{Sources: []string{src}})
		if !errors.Is(err, ErrConfig) || strings.Contains(err.Error(), "confidential") {
			t.Fatalf("invalid URL: %v", err)
		}
		checkNoSecret(t, err)
		requireEmptyDir(t, dir)
	}
	unsafeCache := NewFetcher("https:/example.org/cache?key=confidential", "", time.Second, false, true)
	_, _, cacheErr := unsafeCache.Open(t.Context(), RequestSpec{URLOrPath: srv.URL})
	if !errors.Is(cacheErr, ErrConfig) {
		t.Fatal("accepted a URL as cache directory")
	}
	checkNoSecret(t, cacheErr)
	src := srv.URL + "?apikey=confidential"
	_, err := FetchGeofeeds(t.Context(), f, GeofeedConfig{Sources: []string{src}})
	if !errors.Is(err, ErrFormat) || strings.Contains(err.Error(), "confidential") {
		t.Fatalf("reflected credential: %v", err)
	}
	checkNoSecret(t, err)
	requireEmptyDir(t, dir)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	spec := RequestSpec{URLOrPath: src, CacheKey: "sample", CacheTTL: time.Hour}
	spec.Validate = func(*io.SectionReader) error {
		cancel()

		return nil
	}
	path, cleanup, err := f.Open(ctx, spec)
	if !errors.Is(err, context.Canceled) || path != "" || cleanup != nil {
		t.Fatalf("canceled publication: path=%q err=%v", path, err)
	}
	requireEmptyDir(t, dir)
}

func checkNoSecret(t *testing.T, err error) {
	t.Helper()
	type joinedError interface {
		error
		Unwrap() []error
	}
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		if strings.Contains(cause.Error(), "confidential") {
			t.Fatal("credential retained in error chain")
		}
		if group, ok := errors.AsType[joinedError](cause); ok {
			for _, child := range group.Unwrap() {
				checkNoSecret(t, child)
			}
		}
	}
}

func TestVerifiedFileSurvivesPathSwap(t *testing.T) {
	t.Parallel()
	const good = "192.0.2.0/24,UZ\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.WriteString(w, good); err != nil {
			t.Errorf("response: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	f := NewFetcher(t.TempDir(), "", time.Second, false, true)
	spec := RequestSpec{URLOrPath: srv.URL, CacheKey: "geo", CacheTTL: time.Hour, Validate: validateFixture}
	blob, release, err := f.Open(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if cleanupErr := release(); cleanupErr != nil {
		t.Fatal(cleanupErr)
	}
	f.DryRun = true
	local := filepath.Join(t.TempDir(), "feed")
	if err := os.WriteFile(local, []byte(good), cacheFileMode); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{blob, local} {
		if path == local {
			spec.URLOrPath = local
		}
		called := false
		spec.Validate = func(r *io.SectionReader) error {
			called = true
			if err := os.Rename(path, path+".saved"); err != nil {
				return err
			}
			if err := os.WriteFile(path, []byte("198.51.100.0/24,DE\n"), cacheFileMode); err != nil {
				return err
			}
			snap, parseErr := ParseGeofeedCSV(r, "UZ")
			if parseErr != nil || len(snap.Observations) != 1 || snap.Observations[0].Country != "UZ" {
				t.Fatalf("parsed replacement file: %v, %v", snap, parseErr)
			}

			return nil
		}
		_, cleanup, openErr := f.Open(t.Context(), spec)
		if openErr != nil || !called {
			t.Fatalf("verified file was not parsed: %v", openErr)
		}
		if cleanupErr := cleanup(); cleanupErr != nil {
			t.Fatal(cleanupErr)
		}
	}
}

func TestLocalFileGuards(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "feed")
	if err := os.WriteFile(path, []byte("feed"), cacheFileMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, path+".dir"); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(path+".fifo", cacheFileMode); err != nil {
		t.Fatal(err)
	}
	f := NewFetcher("", "", time.Second, true, false)
	for _, bad := range []string{path + ".link", filepath.Join(path+".dir", "feed")} {
		requireOpenFailure(t, f, RequestSpec{URLOrPath: bad}, ErrDownload)
	}
	for _, bad := range []string{dir, path + ".fifo"} {
		requireOpenFailure(t, f, RequestSpec{URLOrPath: bad}, ErrFormat)
	}
	f.MaxBytes = 1
	requireOpenFailure(t, f, RequestSpec{URLOrPath: path}, ErrFormat)
}

func TestCacheRejectsReplacedDownload(t *testing.T) {
	t.Parallel()
	checkRejectedDownload(t, false)
}

func TestCacheRejectsModifiedDownload(t *testing.T) {
	t.Parallel()
	checkRejectedDownload(t, true)
}

func checkRejectedDownload(t *testing.T, inPlace bool) {
	t.Helper()
	const (
		refresh     = "198.51.100.0/24,UZ\n"
		replacement = "198.51.100.0/24,DE\n"
	)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		body := cachePayload
		if hits.Add(1) > 1 {
			body = refresh
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	f := NewFetcher(dir, "", time.Second, false, true)
	t.Cleanup(f.Client.CloseIdleConnections)
	spec := RequestSpec{URLOrPath: srv.URL, CacheKey: "geo", CacheTTL: time.Minute, Validate: validateFixture}
	blob := openGeneration(t, f, spec)
	ref := expireReference(t, dir)
	before, err := os.ReadFile(ref)
	if err != nil {
		t.Fatal(err)
	}
	files := cacheFiles(t, dir)
	var staged string
	spec.Validate = func(r *io.SectionReader) error {
		paths, globErr := filepath.Glob(filepath.Join(dir, ".staging-*", ".georoute-dl-*"))
		if globErr != nil || len(paths) != 1 {
			t.Fatalf("download paths: %v, %v", paths, globErr)
		}
		staged = paths[0]
		if inPlace {
			if parseErr := validateFixture(r); parseErr != nil {
				t.Fatal(parseErr)
			}
			info, statErr := os.Lstat(staged)
			if statErr != nil {
				t.Fatal(statErr)
			}
			if writeErr := os.WriteFile(staged, []byte(replacement), cacheFileMode); writeErr != nil {
				t.Fatal(writeErr)
			}
			// Keep size, inode and mtime unchanged so only the digest detects the mutation.
			if timeErr := os.Chtimes(staged, info.ModTime(), info.ModTime()); timeErr != nil {
				t.Fatal(timeErr)
			}
			after, inspectErr := os.Lstat(staged)
			if inspectErr != nil || !os.SameFile(info, after) || after.Size() != info.Size() ||
				!after.ModTime().Equal(info.ModTime()) {
				t.Fatalf("mutation changed candidate metadata: %v", inspectErr)
			}

			return nil
		}
		if removeErr := os.Remove(staged); removeErr != nil {
			t.Fatal(removeErr)
		}
		if writeErr := os.WriteFile(staged, []byte(replacement), cacheFileMode); writeErr != nil {
			t.Fatal(writeErr)
		}

		return validateFixture(r)
	}
	expected := map[string]string{ref: string(before), blob: cachePayload}
	if inPlace {
		requireOpenFailure(t, f, spec, ErrFormat)
		if staged == "" || hits.Load() != 2 {
			t.Fatal("refresh candidate was not validated")
		}
		assertCacheUnchanged(t, dir, files)
	} else {
		requireOpenFailure(t, f, spec, fsio.ErrArtifact)
		expected[staged] = replacement
	}
	for path, want := range expected {
		if got, readErr := os.ReadFile(path); readErr != nil || string(got) != want {
			t.Fatalf("changed %s: %q, %v", path, got, readErr)
		}
	}
	for _, path := range []string{ref, blob} {
		if info, statErr := os.Lstat(path); statErr != nil || !os.SameFile(files[path], info) ||
			!files[path].ModTime().Equal(info.ModTime()) {
			t.Fatalf("replaced cache entry %s: %v", path, statErr)
		}
	}
	digest := sha256.Sum256([]byte(refresh))
	if _, statErr := os.Lstat(blobPath(ref, digest[:])); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("published unverified blob: %v", statErr)
	}
}

func stageCacheFixture(t *testing.T, dir string, body []byte) *stagedDownload {
	t.Helper()
	stage, err := newStagingFile(dir, os.CreateTemp)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cleanupErr := stage.cleanup(); cleanupErr != nil {
			t.Error(cleanupErr)
		}
	})
	if _, err = stage.file.Write(body); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	spec := RequestSpec{Validate: validateFixture}
	if err = spec.finishDownload(stage, digest[:]); err != nil {
		t.Fatal(err)
	}

	return stage
}

func TestReferenceRejectsReplacedBlob(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ref := filepath.Join(dir, "feed.ref")
	old := sha256.Sum256([]byte("previous"))
	before := cacheRecord(ref, old[:])
	if err := os.WriteFile(ref, before, cacheFileMode); err != nil {
		t.Fatal(err)
	}
	body := []byte(cachePayload)
	digest := sha256.Sum256(body)
	blob := blobPath(ref, digest[:])
	stage := stageCacheFixture(t, dir, body)
	if err := os.Link(stage.file.Name(), blob); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(blob); err != nil {
		t.Fatal(err)
	}
	// Identical bytes must not conceal a different inode after linking.
	if err := os.WriteFile(blob, body, cacheFileMode); err != nil {
		t.Fatal(err)
	}
	root, name, err := fsio.OpenParent(ref)
	if err != nil {
		t.Fatal(err)
	}
	defer fsio.CloseQuietly(root)
	pin := &pinnedFile{path: blob, info: stage.info}
	err = replaceReference(t.Context(), root, stage, name, cacheRecord(ref, digest[:]), pin)
	if !errors.Is(err, fsio.ErrArtifact) {
		t.Fatalf("accepted replaced blob: %v", err)
	}
	if got, readErr := os.ReadFile(ref); readErr != nil || !bytes.Equal(got, before) {
		t.Fatalf("changed reference: %x, %v", got, readErr)
	}
}

func TestCachePublishLockCancellation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		ref := filepath.Join(dir, "feed.ref")
		old := sha256.Sum256([]byte("previous"))
		before := cacheRecord(ref, old[:])
		body := []byte("replacement")
		digest := sha256.Sum256(body)
		tmp := stageCacheFixture(t, dir, body)
		for path, data := range map[string][]byte{ref: before, blobPath(ref, old[:]): []byte("previous")} {
			if err := os.WriteFile(path, data, cacheFileMode); err != nil {
				t.Fatal(err)
			}
		}
		lock, err := fsio.AcquireLock(filepath.Join(dir, CacheLockName))
		if err != nil {
			t.Fatal(err)
		}
		defer fsio.CloseQuietly(lock)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() {
			synctest.Wait()
			cancel()
		}()
		path, cleanup, publishErr := publishCache(ctx, tmp, ref, digest[:], sourcehttp.Validators{})
		if !errors.Is(publishErr, context.Canceled) || !strings.Contains(publishErr.Error(), "wait lock") ||
			path != "" || cleanup != nil {
			t.Fatalf("lock wait: %q, %v", path, publishErr)
		}
		after, readErr := os.ReadFile(ref)
		if readErr != nil || !bytes.Equal(before, after) {
			t.Fatalf("changed reference: %x, %v", after, readErr)
		}
		if _, statErr := os.Stat(blobPath(ref, digest[:])); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("unexpected replacement blob: %v", statErr)
		}
	})
}

func TestCacheReferenceRollback(t *testing.T) {
	t.Parallel()
	for _, existing := range []bool{false, true} {
		dir := t.TempDir()
		ref := filepath.Join(dir, "blocked.ref")
		if err := os.Mkdir(ref, 0o700); err != nil {
			t.Fatal(err)
		}
		body := []byte("192.0.2.0/24,UZ\n")
		digest := sha256.Sum256(body)
		path := blobPath(ref, digest[:])
		var before os.FileInfo
		if existing {
			if err := os.WriteFile(path, body, cacheFileMode); err != nil {
				t.Fatal(err)
			}
			var statErr error
			before, statErr = os.Stat(path)
			if statErr != nil {
				t.Fatal(statErr)
			}
		}
		tmp := stageCacheFixture(t, dir, body)
		got, cleanup, err := publishCache(t.Context(), tmp, ref, digest[:], sourcehttp.Validators{})
		if !errors.Is(err, ErrDownload) || !strings.Contains(err.Error(), "publish cache reference") ||
			cleanup != nil || got != "" {
			t.Fatalf("unexpected publication: %q, %v", got, err)
		}
		after, err := os.Stat(path)
		if existing && (err != nil || !os.SameFile(before, after)) {
			t.Fatalf("removed shared blob: %v", err)
		}
		if !existing && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("orphan blob: %v", err)
		}
	}
}

func TestRequestKeysFollowSourceAndDatabase(t *testing.T) {
	t.Parallel()
	const (
		first  = "192.0.2.0/24"
		second = "198.51.100.0/24"
	)
	db1 := zipSingleCSV(t, "db.csv", "3221225984,3221226239,UZ,Example\n")
	db2 := zipSingleCSV(t, "db.csv", "3325256704,3325256959,UZ,Example\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		switch r.URL.Path {
		case "/first":
			body = []byte(first + ",UZ\n")
		case "/second":
			body = []byte(second + ",UZ\n")
		default:
			body = db1
			if r.URL.Query().Get("file") == "DB2" {
				body = db2
			}
		}
		if _, err := w.Write(body); err != nil {
			t.Errorf("write: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	f := NewFetcher(t.TempDir(), "", time.Second, false, true)
	tok := mustToken(t, "confidential_token_fixture")
	for _, run := range []struct {
		code string
		path string
		want string
	}{
		{"DB1", "/first", first},
		{"DB2", "/second", second},
		{"DB1", "/first", first},
	} {
		geo, err := FetchGeofeeds(t.Context(), f, GeofeedConfig{Sources: []string{srv.URL + run.path}})
		if err != nil || len(geo.Observations) != 1 || geo.Observations[0].Prefix.String() != run.want {
			t.Fatalf("geofeed %s: %v, %v", run.path, geo, err)
		}
		db, err := FetchIP2Location(t.Context(), f, IP2LocationConfig{
			DownloadURL:  srv.URL,
			DBFileOrCode: run.code,
			Token:        tok,
		})
		if err != nil || len(db.Observations) != 1 || db.Observations[0].Prefix.String() != run.want {
			t.Fatalf("database %s: %v, %v", run.code, db, err)
		}
		f.DryRun = run.code == "DB2"
	}
}

func TestCacheRandomReadsVerifyEveryBlock(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "feed.blob")
	content := bytes.Repeat([]byte("a"), blobBlockSize+1)
	if err := os.WriteFile(path, content, cacheFileMode); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(content)
	for _, mutate := range []bool{false, true} {
		spec := RequestSpec{Validate: func(r *io.SectionReader) error {
			var b [1]byte
			if _, err := r.ReadAt(b[:], blobBlockSize); err != nil {
				t.Fatal(err)
			}
			if mutate {
				content[0] = 'b'
				if err := os.WriteFile(path, content, cacheFileMode); err != nil {
					t.Fatal(err)
				}
			}
			_, err := r.ReadAt(b[:], 0)
			if mutate && !errors.Is(err, ErrFormat) {
				t.Fatalf("accepted changed block: %v", err)
			}

			return err
		}}
		err := parseBlob(path, digest[:], int64(len(content)), spec)
		if (mutate && !errors.Is(err, ErrFormat)) || (!mutate && err != nil) {
			t.Fatalf("mutation=%t error=%v", mutate, err)
		}
	}
}

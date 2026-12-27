package providers

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"github.com/ioplane/georoute/internal/provenance"
)

func FuzzParseRIRDelegated(f *testing.F) {
	f.Add("ripencc|UZ|ipv4|192.0.2.0|256|20200101|allocated\nripencc|UZ|asn|64496|2|20200101|allocated\n")
	f.Add("arin|US|ipv6|2001:db8::|32|20200101|allocated\n")

	f.Fuzz(func(t *testing.T, body string) {
		snap, err := ParseRIRDelegated(strings.NewReader(body), "UZ")
		if err != nil {
			return
		}
		for _, o := range snap.Observations {
			if _, normErr := o.Normalize(); normErr != nil {
				t.Fatalf("ParseRIRDelegated emitted invalid observation %+v: %v", o, normErr)
			}
		}
	})
}

func FuzzParseGeofeedCSV(f *testing.F) {
	f.Add("192.0.2.0/24,UZ,UZ-TK,Tashkent,\n198.51.100.0/24,,,,\n")
	f.Add("# comment\n2001:db8::/32,DE,DE-HE,Frankfurt,\n")

	f.Fuzz(func(t *testing.T, body string) {
		snap, err := ParseGeofeedCSV(strings.NewReader(body), "UZ")
		if err != nil {
			return
		}
		for _, o := range snap.Observations {
			if _, normErr := o.Normalize(); normErr != nil {
				t.Fatalf("ParseGeofeedCSV emitted invalid observation %+v: %v", o, normErr)
			}
		}
	})
}

func FuzzParseMRTTableDumpV2(f *testing.F) {
	f.Add([]byte{
		0, 0, 0, 1, // timestamp
		0, 13, // TABLE_DUMP_V2
		0, 1, // PEER_INDEX_TABLE
		0, 0, 0, 8, // length 8 (RFC 6396 §4.3.1: 4B BGP ID + 2B view len + 2B peer count)
		0, 0, 0, 0, // collector BGP ID
		0, 0, // view name len
		0, 0, // peer count 0
	})
	f.Add(buildMRTEntries(netip.MustParsePrefix("192.0.2.0/25"), mrtASPath(64496)))

	targetASNs := map[uint32]provenance.ProviderType{64496: provenance.ProviderISP}
	f.Fuzz(func(t *testing.T, raw []byte) {
		snap, err := ParseMRTTableDumpV2(bytes.NewReader(raw), "UZ", targetASNs)
		if err != nil {
			if snap != nil {
				t.Fatalf("published MRT snapshot on error: %v", err)
			}

			return
		}
		for _, route := range snap.DFZRoutes {
			p := route.Prefix
			if !p.IsValid() || p != p.Masked() || p.Bits() == 0 || !provenance.ValidDFZASN(route.OriginASN) {
				t.Fatalf("ParseMRTTableDumpV2 emitted invalid DFZ route %+v", route)
			}
		}
		for _, o := range snap.Observations {
			if _, normErr := o.Normalize(); normErr != nil {
				t.Fatalf("ParseMRTTableDumpV2 emitted invalid observation %+v: %v", o, normErr)
			}
		}
	})
}

func FuzzParseIPInfoJSONL(f *testing.F) {
	f.Add(`{"network":"192.0.2.0/24","country_code":"UZ","asn":"AS64496","as_name":"Uztelecom","as_type":"isp"}`)
	f.Add(`{"start_ip":"198.51.100.0","end_ip":"198.51.100.255","country":"UZ","privacy":{"vpn":true}}`)
	f.Add(`{"asn":"AS64496","country":"UZ","prefixes":[{"netblock":"192.0.2.0/25","country":"UZ"}]}`)

	f.Fuzz(func(t *testing.T, body string) {
		snap, err := ParseIPInfoJSONL(strings.NewReader(body), "UZ")
		if err != nil {
			return
		}
		for _, o := range snap.Observations {
			if _, normErr := o.Normalize(); normErr != nil {
				t.Fatalf("ParseIPInfoJSONL emitted invalid observation %+v: %v", o, normErr)
			}
		}
	})
}

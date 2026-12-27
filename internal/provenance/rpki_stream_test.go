package provenance

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"testing"
	"testing/iotest"
)

func TestStreamVRPJSONFullExport(t *testing.T) {
	t.Parallel()
	const aspa = `{"customer_asid":64496,"providers":[64497]}`
	aspas := strings.Repeat(aspa+",", maxVRPFieldBytes/len(aspa)) + aspa
	raw := `{"metadata":{"counts":{}},
		"aspas":[` + aspas + `],
		"roas":[{"asn":64496,"prefix":"192.0.2.0/24","maxLength":24,"ta":"example"}],
		"bgpsec_keys":[{"asn":64496}],
		"nonfunc_cas":[` + strings.Repeat(`{"ta":"example"},`, 4096) + `{}],
		"spls":[{"asn":64496,"prefixes":["192.0.2.0/24"]}]}`
	table, err := ParseVRPJSON(strings.NewReader(raw))
	if err != nil || table.Len() != 1 || table.Validate(netip.MustParsePrefix("192.0.2.0/24"), 64496) != RPKIValid {
		t.Fatalf("full export: table=%v err=%v", table, err)
	}
}

func TestStreamVRPJSONRejectsInvalidExport(t *testing.T) {
	t.Parallel()
	const valid = `{"asn":64496,"prefix":"192.0.2.0/24"}`
	for _, raw := range []string{
		"", "{}", "[]", `{"roas":[]}`, `{"roas":null}`, `{"roas":[` + valid + `]}` + "{}",
		`{"roas":[` + valid + `],"other":[]}`, `{"roas":[` + valid + `],"metadata":false}`,
		`{"roas":[` + valid + `],"aspas":[],"unknown":[]}`,
		`{"roas":[` + valid + `],"aspas":[],"\u0061spas":[]}`,
		`{"roas":[` + valid + `],"spls":[{"asn":64496},]}`,
		`{"roas":[` + valid + `],"bgpsec_keys":{}}`,
		`{"roas":[` + valid + `],"roas":[` + valid + `]}`, `{"roas":[` + valid + `,null]}`,
		`{"roas":[{"prefix":"192.0.2.0/24"}]}`, `{"roas":[{"asn":64496}]}`,
		`{"roas":[{"asn":64496,"prefix":"192.0.2.1/24"}]}`,
		`{"roas":[{"asn":64496,"prefix":"2001:db8::/32","maxLength":129}]}`,
		`{"roas":[{"asn":64496,"prefix":"192.0.2.0/24","maxLength":23}]}`,
		`{"roas":[{"asn":64496,"prefix":"192.0.2.0/24","maxLength":0}]}`,
		`{"roas":[{"asn":64496,"prefix":"192.0.2.0/24","maxLength":"25"}]}`,
		`{"roas":[{"asn":64496,"prefix":"192.0.2.0/24","ta":1}]}`,
		`{"roas":[{"asn":64496,"prefix":"192.0.2.0/24","unknown":1}]}`,
		`{"roas":[` + valid + `,{"asn":"ASbad","prefix":"203.0.113.0/24"}]}`,
		`{"roas":[{"asn":64496,"asn":64496,"prefix":"192.0.2.0/24"}]}`,
		`{"roas":[{"asn":64496,"\u0061sn":64497,"prefix":"192.0.2.0/24"}]}`,
		`{"roas":[{"asn":64496,"prefix":"192.0.2.0/24","pre\u0066ix":"192.0.2.0/24"}]}`,
		`{"roas":[{"asn":null,"prefix":"192.0.2.0/24"}]}`,
		`{"roas":[{"asn":64496.5,"prefix":"192.0.2.0/24"}]}`,
		`{"roas":[{"asn":4294967296,"prefix":"192.0.2.0/24"}]}`,
	} {
		table, err := ParseVRPJSON(iotest.OneByteReader(strings.NewReader(raw)))
		if !errors.Is(err, ErrInvalidVRP) || table != nil {
			t.Fatalf("%q returned table %v and error %v", raw, table, err)
		}
	}
	doc := `{"roas":[` + valid + `]}`
	stop := func(VRP) error { return io.ErrClosedPipe }
	if err := StreamVRPJSON(strings.NewReader(doc), stop); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("lost visitor error: %v", err)
	}
	reader := io.MultiReader(strings.NewReader(doc), iotest.ErrReader(io.ErrUnexpectedEOF))
	if table, err := ParseVRPJSON(reader); table != nil || !errors.Is(err, ErrInvalidVRP) {
		t.Fatalf("read failure published %v: %v", table, err)
	}
}

func TestStreamVRPJSONEquivalence(t *testing.T) {
	t.Parallel()
	for _, root := range []string{"192.0.2.0/24", "2001:db8::/32"} {
		p := netip.MustParsePrefix(root)
		for length := p.Bits(); length <= p.Addr().BitLen(); length++ {
			const format = `{"metadata":{},"roas":[{"asn":"AS64496","prefix":%q,"maxLength":%d},{"asn":0,"prefix":%q}]}`
			raw := fmt.Sprintf(format, root, length, root)
			table, err := ParseVRPJSON(iotest.OneByteReader(strings.NewReader(raw)))
			if err != nil || table.Len() != 2 || len(table.AS0Disavowed()) != 1 {
				t.Fatalf("parse %s: %v", raw, err)
			}
			for bits := p.Bits(); bits <= p.Addr().BitLen(); bits++ {
				probe := netip.PrefixFrom(p.Addr(), bits)
				want := RPKIValid
				if bits > length {
					want = RPKIInvalid
				}
				if table.Validate(probe, 64496) != want || table.Validate(probe, 64497) != RPKIInvalid {
					t.Fatalf("incorrect validation for %s at maxLength %d", probe, length)
				}
			}
		}
	}
}

func TestStreamVRPJSONLimit(t *testing.T) {
	t.Parallel()
	const doc = `{"roas":[{"prefix":"192.0.2.0/24","asn":64496}]}`
	for _, suffix := range []string{"", " ", "  "} {
		input := &io.LimitedReader{R: strings.NewReader(doc + suffix), N: int64(len(doc)) + 1}
		err := decodeVRPJSON(input, func(VRP) error { return nil })
		if (suffix == "") != (err == nil) {
			t.Fatalf("extra bytes %d: %v", len(suffix), err)
		}
	}
}

func TestVRPRecordBudget(t *testing.T) {
	t.Parallel()
	const row = `{"asn":64496,"prefix":"192.0.2.0/24"}`
	for _, extra := range []int{0, 1} {
		padding := strings.Repeat(" ", (64<<10)-len(row)+extra)
		record := strings.Replace(row, ":", ":"+padding, 1)
		raw := `{"roas":[` + row + "," + record + "," + row + `]}`
		table, err := ParseVRPJSON(strings.NewReader(raw))
		if extra == 0 && (err != nil || table.Len() != 3) {
			t.Fatalf("exact VRP: %v", err)
		}
		if extra != 0 && (!errors.Is(err, ErrInvalidVRP) || table != nil) {
			t.Fatalf("oversized VRP: %v", err)
		}
	}
}

func TestVRPFieldBudget(t *testing.T) {
	t.Parallel()
	const roa = `{"\u0061sn":64496,"prefix":"192.0.2.0/24","ta":"a\"b"}`
	doc := `{"roas":[` + roa + `]}`
	if table, err := ParseVRPJSON(strings.NewReader(doc)); err != nil || table.Len() != 1 {
		t.Fatalf("valid escaped key: %v", err)
	}
	for _, start := range []string{
		`{"roas":[{"asn":64496,"prefix":"192.0.2.0/24","ta":"`,
		`{"roas":[{"`,
		`{"metadata":{"key":"`,
		`{"aspas":[{"key":"`,
		`{"metadata":{"`,
		`{"roas":[{"asn":1`,
	} {
		large := strings.NewReader(strings.Repeat("1", 4*maxVRPFieldBytes))
		input := io.MultiReader(strings.NewReader(start), large, strings.NewReader(`"}]}`))
		if table, err := ParseVRPJSON(input); !errors.Is(err, ErrInvalidVRP) || table != nil || large.Len() == 0 {
			t.Fatalf("unbounded field after %q: %v, %d unread", start, err, large.Len())
		}
	}
	metadata := strings.Repeat("0,", maxVRPFieldBytes)
	raw := `{"metadata":{"items":[` + metadata + `0]},"roas":[` + roa + `]}`
	if table, err := ParseVRPJSON(strings.NewReader(raw)); !errors.Is(err, ErrInvalidVRP) || table != nil {
		t.Fatalf("accepted oversized metadata: %v", err)
	}
}

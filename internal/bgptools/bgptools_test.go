package bgptools

import (
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/ioplane/georoute/internal/provenance"
	"github.com/ioplane/georoute/internal/providers"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

type bgpTransport func(*http.Request) (*http.Response, error)

func (transport bgpTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return transport(req)
}

func TestBGPFailedRefresh(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "table.jsonl")
	if err := os.WriteFile(path, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	stale := time.Now().Add(-3 * time.Hour)
	if err := os.Chtimes(path, stale, stale); err != nil {
		t.Fatal(err)
	}
	cfg := Config{CacheDir: dir, UserAgent: "test ops@example.org", HTTPTimeout: time.Second}
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	calls := 0
	http.DefaultTransport = bgpTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.UserAgent() != cfg.UserAgent || req.URL.String() != "https://bgp.tools/table.jsonl" {
			t.Error("unexpected request")
		}

		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("broken"))}, nil
	})
	err := cachedFetch(t.Context(), cfg, "table.jsonl", 2*time.Hour, func(r io.Reader) error {
		_, parseErr := ParseTable(r, map[uint32]bool{42: true})

		return parseErr
	})
	if err == nil || calls != 1 {
		t.Fatal("expected one failed refresh")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "previous" {
		t.Fatal("lost cache", err)
	}
}

func TestBGPInvalidData(t *testing.T) {
	t.Parallel()
	want := map[uint32]bool{42: true}
	for _, data := range []string{
		"",
		"{",
		`{"CIDR":"::/0","ASN":42}`,
		`{"CIDR":"invalid","ASN":42}`,
		`{"CIDR":"10.0.0.0/8","ASN":-1}`,
		`{"CIDR":"10.1.1.1/8","ASN":42}`,
		`{"CIDR":"10.0.0.0/8","ASN":43,"ASN":42}`,
		strings.Repeat("x", maxLine+1),
	} {
		if _, err := ParseTable(strings.NewReader(data), want); err == nil {
			t.Fatal("accepted invalid table")
		}
	}
	for _, data := range []string{
		"",
		"asn,name,class",
		"asn,name,class\nAS42,broken",
		"asn,name,class\nAS4294967296,name,class",
	} {
		if CheckASNs(strings.NewReader(data), want) == nil {
			t.Fatal("accepted invalid ASN list")
		}
	}
	if scanBGP(strings.NewReader("abc\ndef"), 6, func([]byte) error { return nil }) == nil {
		t.Fatal("accepted oversized stream")
	}
}

func TestCollectMultiSourceDFZOrigins(t *testing.T) {
	t.Parallel()
	const first = `{"CIDR":"192.0.2.0/24","ASN":64496}` + "\n"
	for _, tc := range []struct {
		name string
		row  string
		bad  bool
	}{
		{"non-target origin", `{"CIDR":"192.0.2.0/24","ASN":65536}`, false},
		{"AS0", `{"CIDR":"192.0.2.0/24","ASN":0}`, true},
		{"missing ASN", `{"CIDR":"192.0.2.0/24"}`, true},
		{"string ASN", `{"CIDR":"192.0.2.0/24","ASN":"64496"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := Config{CacheDir: t.TempDir(), ASNs: "64496", UserAgent: "test ops@example.org"}
			for name, data := range map[string]string{
				"asns.csv":    "asn,name,class\nAS64496,Test,Unknown",
				"table.jsonl": first + tc.row,
			} {
				if err := os.WriteFile(filepath.Join(cfg.CacheDir, name), []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			snap, err := CollectMultiSource(t.Context(), cfg, "UZ", providers.NewSnapshot())
			if tc.bad {
				if !errors.Is(err, ErrData) || snap != nil {
					t.Fatalf("invalid row produced %+v, %v", snap, err)
				}

				return
			}
			p := netip.MustParsePrefix("192.0.2.0/24")
			want := []provenance.DFZRoute{{Prefix: p, OriginASN: 64496}, {Prefix: p, OriginASN: 65536}}
			if err != nil || !slices.Equal(snap.DFZRoutes, want) || len(snap.Observations) != 1 ||
				snap.Observations[0].OriginASN != 64496 {
				t.Fatalf("unexpected origins: %+v, %v", snap, err)
			}
		})
	}
}

func TestBGPCachedCandidates(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := Config{
		CacheDir:   dir,
		OutputPath: filepath.Join(dir, "extras"),
		UserAgent:  "test test@example.org",
		ASNs:       "64496",
	}
	for name, data := range map[string]string{
		"asns.csv": "asn,name,class\nAS64496,\"Test, Inc\",Unknown",
		"table.jsonl": `{"CIDR":"2001:db8:1::/48","ASN":64496,"Hits":5}
{"CIDR":"198.51.100.0/24","ASN":64496}
{"CIDR":"192.0.2.0/24","ASN":64497}
{"CIDR":"2001:db8:1::/48","ASN":64496}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ripe := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	ps, err := Extras(t.Context(), cfg, ripe, nil)
	if err != nil || len(ps) != 1 || ps[0].String() != "2001:db8:1::/48" {
		t.Fatal("invalid candidates", err)
	}
	if _, err = os.Stat(cfg.OutputPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("published candidates during collection: %v", err)
	}
}

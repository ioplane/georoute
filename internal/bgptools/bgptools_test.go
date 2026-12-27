package bgptools

import (
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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

func mockBGP(t *testing.T, files map[string]string) bgpTransport {
	t.Helper()
	return func(req *http.Request) (*http.Response, error) {
		body, ok := files[strings.TrimPrefix(req.URL.Path, "/")]
		if !ok || req.URL.Host != "bgp.tools" || req.UserAgent() == "" {
			t.Errorf("unexpected request: %s", req.URL)

			return nil, ErrOptions
		}

		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	}
}

func TestBGPFailedRefresh(t *testing.T) {
	const good = `{"CIDR":"192.0.2.0/24","ASN":64496}`
	files := map[string]string{"table.jsonl": good}
	dir := t.TempDir()
	cfg := Config{
		CacheDir: dir, UserAgent: "test ops@example.org", HTTPTimeout: time.Second,
		CacheTTL: time.Minute, transport: mockBGP(t, files),
	}
	fetch := func() error {
		return cachedFetch(t.Context(), cfg, "table.jsonl", tableCacheTTL, func(r io.Reader) error {
			_, err := ParseTable(r, map[uint32]bool{64496: true})

			return err
		})
	}
	if err := fetch(); err != nil {
		t.Fatal(err)
	}
	refs, err := filepath.Glob(filepath.Join(dir, "*.ref"))
	if err != nil || len(refs) != 1 {
		t.Fatalf("reference: %v, %v", refs, err)
	}
	blobs, err := filepath.Glob(filepath.Join(dir, "*.blob"))
	if err != nil || len(blobs) != 1 {
		t.Fatalf("blob: %v, %v", blobs, err)
	}
	files["table.jsonl"] = "broken"
	if err := fetch(); err != nil {
		t.Fatalf("fresh cache: %v", err)
	}
	stale := time.Now().Add(-2 * time.Minute)
	if err := os.Chtimes(refs[0], stale, stale); err != nil {
		t.Fatal(err)
	}
	if err := fetch(); !errors.Is(err, ErrData) {
		t.Fatalf("expected failed refresh: %v", err)
	}
	cfg.Policy.MaxStaleAge = time.Hour
	staleCount := 0
	cfg.Policy.OnStale = func(key string) {
		if key != "bgptools" {
			t.Errorf("unexpected provider %q", key)
		}
		staleCount++
	}
	cfg.transport = bgpTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
	})
	if err := fetch(); err != nil || staleCount != 1 {
		t.Fatalf("stale table: count=%d err=%v", staleCount, err)
	}
	cfg.DryRun, cfg.CacheTTL = true, time.Hour
	if err := fetch(); err != nil {
		t.Fatalf("lost cache: %v", err)
	}
	swapped := strings.Replace(good, "192.0.2.0", "198.51.100.0", 1)
	if err := os.WriteFile(blobs[0], []byte(swapped), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := fetch(); !errors.Is(err, providers.ErrFormat) {
		t.Fatalf("corrupt cache: %v", err)
	}
}

func TestReservedOriginsRejectedInBothModes(t *testing.T) {
	t.Parallel()
	const valid = `{"CIDR":"192.0.2.0/24","ASN":64496}`
	want := map[uint32]bool{64496: true}
	for _, asn := range []uint32{0, 1<<16 - 1, ^uint32(0)} {
		table := valid + "\n" + `{"CIDR":"198.51.100.0/24","ASN":` + strconv.FormatUint(uint64(asn), 10) + "}"
		if _, err := ParseTable(strings.NewReader(table), want); !errors.Is(err, ErrData) {
			t.Fatalf("ParseTable AS%d: %v", asn, err)
		}
		err := collectTableObservations(strings.NewReader(table), "UZ", want, nil, providers.NewSnapshot())
		if !errors.Is(err, ErrData) {
			t.Fatalf("collectTableObservations AS%d: %v", asn, err)
		}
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
			cfg := Config{CacheDir: t.TempDir(), ASNs: "64496", UserAgent: "test ops@example.org"}
			cfg.transport = mockBGP(t, map[string]string{
				"asns.csv":    "asn,name,class\nAS64496,Test,Unknown",
				"table.jsonl": first + tc.row,
			})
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

func TestDFZIgnoresDefaultRoutes(t *testing.T) {
	t.Parallel()
	const valid = `{"CIDR":"192.0.2.0/24","ASN":64496}`
	want := map[uint32]bool{64496: true}
	for _, ip := range []string{"192.0.2.1", "2001:db8::1"} {
		zero := netip.PrefixFrom(netip.MustParseAddr(ip), 0).Masked()
		row := `{"CIDR":"` + zero.String() + `","ASN":64496}`
		table := row + "\n" + valid
		candidates, err := ParseTable(strings.NewReader(table), want)
		if err != nil || len(candidates) != 1 || candidates[0].Bits() == 0 {
			t.Fatalf("default candidate %s: %v, %v", zero, candidates, err)
		}
		snap := providers.NewSnapshot()
		err = collectTableObservations(strings.NewReader(table), "UZ", want, nil, snap)
		if err != nil || len(snap.DFZRoutes) != 1 || len(snap.Observations) != 1 || snap.DFZRoutes[0].Prefix.Bits() == 0 {
			t.Fatalf("default route %s: %+v, %v", zero, snap, err)
		}
	}
}

func TestBGPCachedCandidates(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		CacheDir:   dir,
		OutputPath: filepath.Join(dir, "extras"),
		UserAgent:  "test test@example.org",
		ASNs:       "64496",
	}
	cfg.transport = mockBGP(t, map[string]string{
		"asns.csv": "asn,name,class\nAS64496,\"Test, Inc\",Unknown",
		"table.jsonl": `{"CIDR":"2001:db8:1::/48","ASN":64496,"Hits":5}
{"CIDR":"198.51.100.0/24","ASN":64496}
{"CIDR":"192.0.2.0/24","ASN":64497}
{"CIDR":"2001:db8:1::/48","ASN":64496}`,
	})
	ripe := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	ps, err := Extras(t.Context(), cfg, ripe, nil)
	if err != nil || len(ps) != 1 || ps[0].String() != "2001:db8:1::/48" {
		t.Fatal("invalid candidates", err)
	}
	cfg.DryRun = true
	cached, err := Extras(t.Context(), cfg, ripe, nil)
	if err != nil || !slices.Equal(ps, cached) {
		t.Fatalf("cached candidates: %v, %v", cached, err)
	}
	if _, err = os.Stat(cfg.OutputPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("published candidates during collection: %v", err)
	}
}

func TestBGPReplayRejectsBlobReplacement(t *testing.T) {
	files := map[string]string{
		"asns.csv":    "asn,name,class\nAS64496,Test,Unknown",
		"table.jsonl": `{"CIDR":"192.0.2.0/24","ASN":64496}`,
	}
	for name, body := range files {
		t.Run(name, func(t *testing.T) {
			cfg := Config{
				CacheDir: t.TempDir(), ASNs: "64496", UserAgent: "test ops@example.org",
				Passes: &providers.Passes{
					Observe: func(provenance.Observation) error { return nil },
					Route:   func(provenance.DFZRoute) error { return nil },
				},
			}
			t.Cleanup(func() {
				if closeErr := cfg.Passes.Close(); closeErr != nil {
					t.Error(closeErr)
				}
			})
			cfg.transport = mockBGP(t, files)
			if _, err := CollectMultiSource(t.Context(), cfg, "UZ", providers.NewSnapshot()); err != nil {
				t.Fatal(err)
			}
			blobs, err := filepath.Glob(filepath.Join(cfg.CacheDir, "*.blob"))
			if err != nil || len(blobs) != 2 {
				t.Fatalf("cache entries: %v %v", blobs, err)
			}
			for _, path := range blobs {
				data, readErr := os.ReadFile(path)
				if readErr != nil {
					t.Fatal(readErr)
				}
				if string(data) == body {
					if err = os.Rename(path, path+".old"); err != nil {
						t.Fatal(err)
					}
					if err = os.WriteFile(path, data, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err = cfg.Passes.Replay(t.Context()); !errors.Is(err, providers.ErrFormat) {
				t.Fatalf("accepted replaced %s: %v", name, err)
			}
		})
	}
}

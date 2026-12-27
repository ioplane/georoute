package ipintel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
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

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

const redacted = "[REDACTED]"

const credential = "private.fixture"

func testClient(t *testing.T, cfg Config, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	cfg.BaseURL = srv.URL
	cfg.RootCAs = x509.NewCertPool()
	cfg.RootCAs.AddCert(srv.Certificate())
	tok, err := TokenFromBytes([]byte(credential))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tok.Zero)
	cfg.Token = tok
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPrefixes(t *testing.T) {
	var calls atomic.Int32
	c := testClient(t, Config{Limit: 2}, func(w http.ResponseWriter, r *http.Request) {
		i := calls.Add(1) - 1
		if i < 0 || i >= 3 {
			t.Error("extra page")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		q := r.URL.Query()
		if r.Method != http.MethodGet || r.URL.Path != "/v1/prefixes" || r.TLS.Version != tls.VersionTLS13 || r.Header.Get("Authorization") != "Bearer "+credential || q.Get("country") != "UZ" || q.Get("limit") != "2" || q.Get("cursor") != []string{"", "a+b", "c2"}[i] || q.Has("cursor") != (i != 0) {
			t.Error("unexpected request")
		}
		_, writeErr := fmt.Fprintf(w, `{"items":[{"prefix":"%s","country":"UZ","source":"iplocate","policy":"201"}],"nextCursor":%s}`, []string{"192.0.2.128/25", "192.0.2.0/25", "192.0.2.0/25"}[i], []string{`"a+b"`, `"c2"`, "null"}[i])
		if writeErr != nil {
			t.Error(writeErr)
		}
	})
	got, err := c.FetchPrefixes(t.Context(), "UZ")
	if err != nil || calls.Load() != 3 || !slices.Equal(got, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}) {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestPageItemLimit(t *testing.T) {
	t.Parallel()
	const limit = 64 << 10
	for _, tc := range []struct {
		name  string
		start string
		end   string
	}{
		{"asn", `{"asn":64496,"org":"`, `"}`},
		{"blocklist", `"`, `"`},
	} {
		for _, size := range []int{limit - 1, limit, limit + 1} {
			item := tc.start + strings.Repeat("a", size-len(tc.start)-len(tc.end)) + tc.end
			p := page{Items: jsontext.Value("[\n  " + item + ",\n  " + item + "\n]")}
			visits := 0
			err := p.visitItems(func(raw jsontext.Value) error {
				visits++
				if string(raw) != item {
					t.Fatalf("%s size=%d: received %d bytes", tc.name, size, len(raw))
				}
				if tc.name == "asn" {
					_, parseErr := parseASNRecord(raw)

					return parseErr
				}

				return nil
			})
			if size > limit {
				if !errors.Is(err, errPage) || visits != 0 {
					t.Fatalf("%s size=%d: visits=%d err=%v", tc.name, size, visits, err)
				}

				continue
			}
			if err != nil || visits != 2 {
				t.Fatalf("%s size=%d: visits=%d err=%v", tc.name, size, visits, err)
			}
		}
	}
}

func TestPageItemSeparators(t *testing.T) {
	t.Parallel()
	const (
		first = `{"asn":64496}`
		start = `{"asn":64497,"org":"`
		end   = `"}`
	)
	space := strings.Repeat(" ", maxItemBytes+1)
	oversized := start + strings.Repeat("x", maxItemBytes+1-len(start)-len(end)) + end
	for _, tc := range []struct {
		wantErr error
		space   string
		second  string
		visits  int
	}{
		{nil, space, `{"asn":64497}`, 2},
		{errPage, space, oversized, 1},
		{errPage, "", oversized, 1},
	} {
		p := page{Items: jsontext.Value("[" + tc.space + first + "," + tc.space + tc.second + "]")}
		visits := 0
		err := p.visitItems(func(raw jsontext.Value) error {
			if visits == 0 && string(raw) != first {
				t.Fatalf("unexpected first element: %s", raw)
			}
			visits++

			return nil
		})
		if !errors.Is(err, tc.wantErr) || visits != tc.visits {
			t.Fatalf("second size=%d: visits=%d err=%v", len(tc.second), visits, err)
		}
	}
}

func TestBlocks(t *testing.T) {
	for _, tc := range []struct {
		want  error
		name  string
		body  string
		pages int
	}{
		{nil, "ok", `{"items":["2001:db8::/32"],"nextCursor":null}`, 1},
		{ErrCursorCycle, "cycle", "", 3},
		{ErrMaxPagesExceeded, "limit", "", 2},
		{errPage, "missing", `{"items":[]}`, 1},
		{errPage, "empty", `{"items":[],"nextCursor":""}`, 1},
		{errPage, "null", `{"items":null,"nextCursor":null}`, 1},
		{errPage, "object", `{"items":{},"nextCursor":null}`, 1},
		{errPage, "partial", `{"items":["192.0.2.0/24",false],"nextCursor":null}`, 1},
		{errPage, "duplicate", `{"items":[],"items":[],"nextCursor":null}`, 1},
		{errPage, "host", `{"items":["192.0.2.1/24"],"nextCursor":null}`, 1},
		{errPage, "invalid", `{"items":["bad"],"nextCursor":null}`, 1},
		{errPage, "case", `{"items":["2001:DB8::/32"],"nextCursor":null}`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testClient(t, Config{MaxPages: tc.pages}, func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				if r.URL.Path != "/v1/blocklists" || q.Get("list") != "x+y" || q.Get("limit") != "1000" {
					t.Error("unexpected filter")
				}
				if tc.body != "" {
					_, writeErr := io.WriteString(w, tc.body)
					if writeErr != nil {
						t.Error(writeErr)
					}
					return
				}
				next := "c1"
				if q.Get("cursor") == "c1" {
					next = "c2"
				}
				_, writeErr := fmt.Fprintf(w, `{"items":["::/0"],"nextCursor":"%s"}`, next)
				if writeErr != nil {
					t.Error(writeErr)
				}
			})
			got, err := c.FetchBlocklists(t.Context(), "x+y")
			if !errors.Is(err, tc.want) || (err != nil && got != nil) || (err == nil && !slices.Equal(got, []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")})) {
				t.Fatalf("got %v, %v", got, err)
			}
		})
	}
}

func TestProblems(t *testing.T) {
	for _, status := range []int{400, 401, 403, 429, 500} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			c := testClient(t, Config{}, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
				w.WriteHeader(status)
				_, writeErr := fmt.Fprintf(w, `{"type":"about:blank","title":"failure","status":%d,"detail":"%s","instance":"/x"}`, status, credential)
				if writeErr != nil {
					t.Error(writeErr)
				}
			})
			_, err := c.FetchPrefixes(t.Context(), "UZ")
			var p *ProblemError
			if !errors.As(err, &p) || p.Status != status || p.Type != "about:blank" || p.Title != "failure" || p.Instance != "/x" || p.Detail != redacted || strings.Contains(err.Error(), credential) {
				t.Errorf("problem mismatch for %d", status)
			}
		})
	}
	t.Run("defaults", func(t *testing.T) {
		c := testClient(t, Config{}, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusBadRequest)
			_, writeErr := io.WriteString(w, `{"title":"Invalid request"}`)
			if writeErr != nil {
				t.Error(writeErr)
			}
		})
		_, err := c.FetchPrefixes(t.Context(), "UZ")
		var p *ProblemError
		if !errors.As(err, &p) || p.Type != "about:blank" || p.Status != http.StatusBadRequest || p.Title != "Invalid request" {
			t.Fatalf("unexpected defaults: %v (%#v)", err, p)
		}
	})
	t.Run("status-mismatch", func(t *testing.T) {
		c := testClient(t, Config{}, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusBadRequest)
			_, writeErr := io.WriteString(w, `{"title":"Mismatch","status":500}`)
			if writeErr != nil {
				t.Error(writeErr)
			}
		})
		_, err := c.FetchPrefixes(t.Context(), "UZ")
		var p *ProblemError
		if errors.As(err, &p) || err == nil {
			t.Fatalf("accepted mismatched status: %v", err)
		}
	})
}

func TestRedirect(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("followed redirect") }))
	defer target.Close()
	c := testClient(t, Config{}, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) })
	c.cfg.RootCAs.AddCert(target.Certificate())
	_, err := c.FetchPrefixes(t.Context(), "UZ")
	if err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("redirect: %v", err)
	}
}

func TestProbes(t *testing.T) {
	c := testClient(t, Config{MaxBodyBytes: 2}, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("authenticated probe")
		}
		switch r.URL.Path {
		case "/healthz":
			_, writeErr := io.WriteString(w, "ok")
			if writeErr != nil {
				t.Error(writeErr)
			}
		case "/readyz":
			_, writeErr := io.WriteString(w, "abc")
			if writeErr != nil {
				t.Error(writeErr)
			}
		default:
			t.Error("unknown probe")
		}
	})
	err := c.Healthz(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	err = c.Readyz(t.Context())
	if !errors.Is(err, ErrBodyTooLarge) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = c.FetchPrefixes(ctx, "UZ")
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestOrigin(t *testing.T) {
	for _, origin := range []string{"http://example.org", "http://localhost.example.org", "ftp://localhost", "https://user@host", "https://host/path", "https://host?key", "https://host:65536", "https://"} {
		_, err := NewClient(Config{BaseURL: origin, AllowInsecureLoopback: true})
		if err == nil {
			t.Errorf("accepted %s", origin)
		}
	}
	for _, origin := range []string{"http://localhost", "http://127.0.0.1:8080", "http://[::1]"} {
		_, err := NewClient(Config{BaseURL: origin})
		if err == nil {
			t.Error("implicit loopback")
		}
		_, err = NewClient(Config{BaseURL: origin, AllowInsecureLoopback: true})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	err := os.WriteFile(path, []byte(credential+"\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := LoadTokenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if tok.String() != redacted || fmt.Sprintf("%#v", tok) != redacted || string(tok.secret) != credential {
		t.Error("token handling")
	}
	buf := tok.secret
	tok.Zero()
	if tok.secret != nil || string(buf) != strings.Repeat("\x00", len(credential)) {
		t.Error("not erased")
	}
	err = os.Symlink(path, path+".link")
	if err != nil {
		t.Fatal(err)
	}
	_, err = LoadTokenFile(path + ".link")
	if err == nil {
		t.Error("accepted link")
	}
	err = os.Chmod(path, 0o400)
	if err != nil {
		t.Fatal(err)
	}
	_, err = LoadTokenFile(path)
	if err == nil {
		t.Error("accepted wrong mode")
	}
	_, err = TokenFromBytes([]byte("a\rb"))
	if err == nil {
		t.Error("accepted CR")
	}
}

func TestRejectInvalidPrefixMetadata(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		source string
		policy string
	}{
		{"operator_override", "201"},
		{"operator_override", "202"},
		{"operator_override", "203"},
		{"operator_override", "block"},
		{"operator_override", "ignore"},
		{"ip2location_proxy", "201"},
		{"ip2location_proxy", "202"},
		{"ip2location_proxy", "203"},
		{"ip2location_proxy", "unknown"},
		{"unknown", "201"},
		{"", "ignore"},
		{"ripestat", "unknown"},
		{"ripestat", ""},
	} {
		t.Run(tc.source+"/"+tc.policy, func(t *testing.T) {
			t.Parallel()
			c := testClient(t, Config{}, func(w http.ResponseWriter, _ *http.Request) {
				_, err := fmt.Fprintf(w, `{"items":[`+
					`{"prefix":"192.0.2.0/24","country":"UZ","source":"ipinfo","policy":"201"},`+
					`{"prefix":"198.51.100.0/24","country":"UZ","source":%q,"policy":%q}],"nextCursor":null}`,
					tc.source, tc.policy)
				if err != nil {
					t.Error(err)
				}
			})
			defer c.Close()
			got, err := c.FetchPrefixRecords(t.Context(), "UZ")
			if !errors.Is(err, errPage) || got != nil {
				t.Fatalf("invalid metadata returned %v, %v", got, err)
			}
		})
	}
}

func TestRejectInvalidPrefixASN(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		"null", "0", "-1", "64496.5", `"64496"`, "4294967295", "4294967296", `64496,"asn":64497`,
	} {
		t.Run(raw, func(t *testing.T) {
			t.Parallel()
			item := fmt.Sprintf(`{"prefix":"192.0.2.0/24","country":"UZ","source":"ipinfo","policy":"201","asn":%s}`, raw)
			got, err := parsePrefixRecord([]byte(item), "UZ")
			if !errors.Is(err, errPage) || got != (PrefixRecord{}) {
				t.Fatalf("invalid ASN returned %v, %v", got, err)
			}
		})
	}
}

func TestPrefixRecordsAndASNs(t *testing.T) {
	c := testClient(t, Config{}, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/prefixes":
			_, writeErr := io.WriteString(w, `{"items":[`+
				`{"prefix":"192.0.2.0/25","country":"UZ","source":"ipinfo","policy":"201","asn":64496},`+
				`{"prefix":"192.0.2.128/25","country":"UZ","source":"ip2location_proxy","policy":"block"},`+
				`{"prefix":"198.51.100.0/24","country":"UZ","source":"rfc8805_geofeed","policy":"202"}`+
				`],"nextCursor":null}`)
			if writeErr != nil {
				t.Error(writeErr)
			}
		case "/v1/asns":
			_, writeErr := io.WriteString(w, `{"items":[{"asn":64496,"org":"Example ISP"}],"nextCursor":null}`)
			if writeErr != nil {
				t.Error(writeErr)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	recs, err := c.FetchPrefixRecords(t.Context(), "UZ")
	if err != nil || len(recs) != 3 || recs[2].Policy != "202" ||
		recs[0].Source != "ipinfo" || recs[0].OriginASN != 64496 {
		t.Fatalf("FetchPrefixRecords = %v, %v", recs, err)
	}
	routable, err := c.FetchPrefixes(t.Context(), "UZ")
	wantRoutable := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/25"),
		netip.MustParsePrefix("198.51.100.0/24"),
	}
	if err != nil || !slices.Equal(routable, wantRoutable) {
		t.Fatalf("FetchPrefixes = %v (want %v), err=%v", routable, wantRoutable, err)
	}
	asns, err := c.FetchASNs(t.Context())
	if err != nil || len(asns) != 1 || asns[0].ASN != 64496 || asns[0].Org != "Example ISP" {
		t.Fatalf("FetchASNs = %v, %v", asns, err)
	}
}

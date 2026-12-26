package gobgp

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/ioplane/georoute/internal/extras"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func feedPrefixes(t *testing.T, s string) []netip.Prefix {
	t.Helper()
	parts := strings.Fields(s)
	ps := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		ps = append(ps, netip.MustParsePrefix(part))
	}

	return ps
}

func testFeedConfig(t *testing.T) Config {
	t.Helper()

	return Config{
		Country:     "uz",
		TargetMode:  ModeRender,
		Community:   "64512:202,64512:201",
		NextHop:     "2001:db8::1",
		LocalPref:   "4294967295",
		Family:      FamilyAll,
		ExcludeFile: filepath.Join(t.TempDir(), "cuts"),
	}
}

func TestRenderDeterministicAndFailClosedEmpty(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	cfg := testFeedConfig(t)
	if err := os.WriteFile(cfg.ExcludeFile, []byte("# protected\n192.0.2.128/25\n::2/128\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ps := feedPrefixes(t, "::1/128 192.0.2.0/24")
	digest := sha256.Sum256([]byte("192.0.2.0/25\n::1/128"))
	want := fmt.Sprintf(`{"schema_version":1,"generated_at_utc":"1970-01-01T00:00:00Z","country":"UZ","communities":["64512:201","64512:202"],"local_pref":4294967295,"next_hop":"2001:db8::1","ipv4_prefixes":["192.0.2.0/25"],"ipv6_prefixes":["::1/128"],"counts":{"ipv4":1,"ipv6":1},"sha256":"%x"}`, digest)

	for i := range 2 {
		got, err := Render(cfg, ps)
		if err != nil || got != want {
			t.Fatalf("run %d: err=%v got=%s want=%s", i, err, got, want)
		}
		slices.Reverse(ps)
	}

	if _, err := Render(cfg, feedPrefixes(t, "::2/128")); !errors.Is(err, ErrEmptyFeed) {
		t.Fatalf("expected ErrEmptyFeed when all prefixes excluded, got %v", err)
	}
}

func TestFeedValidation(t *testing.T) {
	cfg := testFeedConfig(t)
	for field, values := range map[*string][]string{
		&cfg.Community:   {"", "1", "1:", "1:2,", "1:2:3", "-1:0", "1:65536", "65536:1", "1:2, 1:3", "01:2", "1:02", "000:000", "64512:201,64512:201"},
		&cfg.LocalPref:   {"", "-1", "4294967296", "0xff", "1.0"},
		&cfg.NextHop:     {"", "::1%eth0", "1.2.3.4/32", "999.1.1.1", "::ffff:192.0.2.1", "::ffff:c000:201"},
		&cfg.Family:      {"", "v4", "v6", "dual", "IPv4", "IPv6"},
		&cfg.TargetMode:  {"", "apply", "other"},
		&cfg.ExcludeFile: {""},
	} {
		orig := *field
		for _, v := range values {
			*field = v
			if _, err := Validate(cfg); err == nil {
				t.Fatalf("accepted %q", v)
			}
		}
		*field = orig
	}

	const testFeedNextHopV4 = "192.0.2.9"
	cfg.NextHop = testFeedNextHopV4
	cfg.LocalPref = "0"
	cfg.Community = "65535:65535,0:0"
	if _, err := Validate(cfg); err != nil {
		t.Fatal(err)
	}

	path := cfg.ExcludeFile
	for _, data := range []string{"", "# empty", "192.0.2.1/24", "::/129", "10.0.0.0/8\nbad", "192.0.2.1", "::/0 extra", strings.Repeat(" ", extras.MaxFileBytes+1)} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadExcluded(path); err == nil {
			t.Fatal("accepted invalid exclusion file")
		}
	}
	if err := os.WriteFile(path, []byte("::/0"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{path + ".link", path + ".missing", filepath.Dir(path)} {
		if _, err := loadExcluded(bad); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}

	t.Setenv("SOURCE_DATE_EPOCH", "invalid")
	if _, err := Render(cfg, feedPrefixes(t, "0.0.0.0/0")); err == nil {
		t.Fatal("accepted invalid SOURCE_DATE_EPOCH")
	}
}

func TestGoBGPFamilyFilteringAndNextHopMatch(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	cfg := testFeedConfig(t)
	if err := os.WriteFile(cfg.ExcludeFile, []byte("192.0.2.128/25\n2001:db8:1::/48\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mixed := feedPrefixes(t, "192.0.2.0/24 2001:db8::/47")

	cfg.Family = FamilyIPv4
	cfg.NextHop = "2001:db8::1"
	if _, err := Validate(cfg); !errors.Is(err, ErrFeed) {
		t.Fatalf("ipv4 family with ipv6 next-hop: got %v, want ErrFeed", err)
	}
	const testFeedNextHopV4 = "192.0.2.9"
	cfg.Family = FamilyIPv6
	cfg.NextHop = testFeedNextHopV4
	if _, err := Validate(cfg); !errors.Is(err, ErrFeed) {
		t.Fatalf("ipv6 family with ipv4 next-hop: got %v, want ErrFeed", err)
	}

	cfg.Family = FamilyIPv4
	cfg.NextHop = testFeedNextHopV4
	gotV4, err := Render(cfg, mixed)
	if err != nil {
		t.Fatal(err)
	}
	wantV4Hash := fmt.Sprintf("%x", sha256.Sum256([]byte("192.0.2.0/25")))
	wantV4 := fmt.Sprintf(`{"schema_version":1,"generated_at_utc":"1970-01-01T00:00:00Z","country":"UZ","communities":["64512:201","64512:202"],"local_pref":4294967295,"next_hop":"%s","ipv4_prefixes":["192.0.2.0/25"],"ipv6_prefixes":[],"counts":{"ipv4":1,"ipv6":0},"sha256":"%s"}`, testFeedNextHopV4, wantV4Hash)
	if gotV4 != wantV4 {
		t.Fatalf("ipv4 feed:\ngot:  %s\nwant: %s", gotV4, wantV4)
	}

	cfg.Family = FamilyIPv6
	cfg.NextHop = "2001:db8::1"
	gotV6, err := Render(cfg, mixed)
	if err != nil {
		t.Fatal(err)
	}
	wantV6Hash := fmt.Sprintf("%x", sha256.Sum256([]byte("2001:db8::/48")))
	wantV6 := fmt.Sprintf(`{"schema_version":1,"generated_at_utc":"1970-01-01T00:00:00Z","country":"UZ","communities":["64512:201","64512:202"],"local_pref":4294967295,"next_hop":"2001:db8::1","ipv4_prefixes":[],"ipv6_prefixes":["2001:db8::/48"],"counts":{"ipv4":0,"ipv6":1},"sha256":"%s"}`, wantV6Hash)
	if gotV6 != wantV6 {
		t.Fatalf("ipv6 feed:\ngot:  %s\nwant: %s", gotV6, wantV6)
	}

	cfg.Family = FamilyIPv4
	cfg.NextHop = testFeedNextHopV4
	if _, err := Render(cfg, feedPrefixes(t, "2001:db8::/48")); !errors.Is(err, ErrEmptyFeed) {
		t.Fatalf("ipv4 family with only ipv6 prefixes: got %v, want ErrEmptyFeed", err)
	}
}

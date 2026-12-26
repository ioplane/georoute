package extras

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/ioplane/georoute/internal/cover"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestLoadExtrasAndBounds(t *testing.T) {
	t.Parallel()

	cases := []struct {
		wantErr error
		name    string
		content string
		path    string
		want    []string
		family  int
	}{
		{name: "unset", family: FamilyV4, path: "<unset>", want: nil},
		{name: "empty", family: FamilyV4, content: "", want: nil},
		{name: "comments", family: FamilyV4, content: "# comment\n", want: nil},
		{
			name:    "valid v4 + inline comments + BOM + CRLF",
			family:  FamilyV4,
			content: "\xef\xbb\xbf198.51.100.0/26 # A\r\n  198.51.100.64/26\r\n192.0.2.1/24\n",
			want:    []string{"198.51.100.0/26", "198.51.100.64/26", "192.0.2.0/24"},
		},
		{name: "valid v6", family: FamilyV6, content: "2001:db8::/32\n", want: []string{"2001:db8::/32"}},
		{name: "invalid prefix", family: FamilyV4, content: "not-a-prefix\n", wantErr: ErrInvalidPrefix},
		{name: "v4 default route", family: FamilyV4, content: "0.0.0.0/0\n", wantErr: ErrInvalidPrefix},
		{name: "v6 default route", family: FamilyV6, content: "::/0\n", wantErr: ErrInvalidPrefix},
		{name: "v6 in v4", family: FamilyV4, content: "2001:db8::/32\n", wantErr: ErrFamilyMismatch},
		{name: "v4 in v6", family: FamilyV6, content: "198.51.100.0/26\n", wantErr: ErrFamilyMismatch},
		{name: "unknown family", family: 99, content: "198.51.100.0/26\n", wantErr: ErrFamilyMismatch},
		{name: "missing", family: FamilyV4, path: "<missing>", wantErr: os.ErrNotExist},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			path := c.path
			switch path {
			case "<unset>":
				path = ""
			case "<missing>":
				path = filepath.Join(t.TempDir(), "missing.list")
			case "":
				path = writeTempFile(t, c.content)
			}
			got, err := Load(path, c.family)
			if c.wantErr != nil {
				if !errors.Is(err, c.wantErr) {
					t.Fatalf("got err %v, want %v", err, c.wantErr)
				}

				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			var gotStrs []string
			for _, p := range got {
				gotStrs = append(gotStrs, p.String())
			}
			if !slices.Equal(gotStrs, c.want) {
				t.Fatalf("got %v, want %v", gotStrs, c.want)
			}
		})
	}

	tooBig := writeTempFile(t, strings.Repeat("# pad\n", (MaxFileBytes/6)+1))
	if _, err := Load(tooBig, FamilyV4); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}

	longLine := writeTempFile(t, "# "+strings.Repeat("x", MaxLineBytes)+"\n")
	if _, err := Load(longLine, FamilyV4); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("expected ErrLineTooLong, got %v", err)
	}

	emptyExcl := writeTempFile(t, "# empty\n")
	if _, err := LoadNonEmptyCanonicalCIDRs(emptyExcl); !errors.Is(err, ErrEmptyCIDRFile) {
		t.Fatalf("expected ErrEmptyCIDRFile, got %v", err)
	}

	extFile := writeTempFile(t, "192.0.2.0/25\n192.0.2.128/25\n")
	loaded, err := Load(extFile, FamilyV4)
	if err != nil {
		t.Fatal(err)
	}
	if agg := cover.Aggregate(loaded); !slices.Equal(agg, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}) {
		t.Fatalf("Aggregate(loaded) = %v", agg)
	}
}

func FuzzLoadExtras(f *testing.F) {
	f.Add("192.0.2.0/24\n# comment\n198.51.100.0/25\n")
	f.Add("\xef\xbb\xbf203.0.113.0/24 # inline\r\n")
	f.Add("0.0.0.0/0\n")

	f.Fuzz(func(t *testing.T, content string) {
		path := filepath.Join(t.TempDir(), "extras.txt")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := Load(path, FamilyV4)
		if err != nil {
			return
		}
		for _, p := range got {
			if !p.IsValid() || p != p.Masked() || !p.Addr().Is4() || p.Addr().Is4In6() || p.Bits() == 0 {
				t.Fatalf("Load returned invalid v4 prefix: %v", p)
			}
		}
	})
}

func writeTempFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "extras.list")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

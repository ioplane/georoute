package main

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// RFC 5737 documentation prefixes for deterministic operator-extras fixtures.
const (
	docExtraA = "198.51.100.0/26"
	docExtraB = "198.51.100.64/26"
	docExtraC = "198.51.100.128/26"
	docExtraD = "203.0.113.0/24"

	mergeB = "10.0.2.0/24"
)

func TestLoadExtras(t *testing.T) {
	t.Parallel()

	//nolint:govet // fieldalignment is informational for test-only struct
	cases := []struct {
		want    []string
		wantErr error
		name    string
		content string
		path    string
		family  int
	}{
		{
			name:   "unset path returns nil without error",
			family: extrasFamilyV4,
			path:   "<unset>",
			want:   nil,
		},
		{
			name:    "empty file returns nil without error",
			family:  extrasFamilyV4,
			content: "",
			want:    nil,
		},
		{
			name:   "comments-only file returns nil without error",
			family: extrasFamilyV4,
			content: `# Managed prefix list
# Sourced from inventory
`,
			want: nil,
		},
		{
			name:   "valid v4 prefixes parse and canonicalize",
			family: extrasFamilyV4,
			content: `# documentation CDN ranges
198.51.100.0/26
198.51.100.64/26
198.51.100.128/26
203.0.113.0/24
`,
			want: []string{
				docExtraA,
				docExtraB,
				docExtraC,
				docExtraD,
			},
		},
		{
			name:   "inline comments stripped",
			family: extrasFamilyV4,
			content: `198.51.100.0/26  # range A
198.51.100.64/26# adjacent
`,
			want: []string{docExtraA, docExtraB},
		},
		{
			name:   "leading whitespace tolerated",
			family: extrasFamilyV4,
			content: `   198.51.100.0/26
	198.51.100.64/26
`,
			want: []string{docExtraA, docExtraB},
		},
		{
			name:   "blank lines skipped",
			family: extrasFamilyV4,
			content: `

198.51.100.0/26

198.51.100.64/26

`,
			want: []string{docExtraA, docExtraB},
		},
		{
			name:    "duplicates preserved (downstream aggregates)",
			family:  extrasFamilyV4,
			content: "198.51.100.0/26\n198.51.100.0/26\n",
			want:    []string{docExtraA, docExtraA},
		},
		{
			name:    "non-canonical prefix is masked",
			family:  extrasFamilyV4,
			content: "10.0.0.1/24\n",
			want:    []string{"10.0.0.0/24"},
		},
		{
			name:    "invalid prefix surfaces sentinel and line number",
			family:  extrasFamilyV4,
			content: "198.51.100.0/26\nnot-a-prefix\n",
			wantErr: errExtrasInvalidPrefix,
		},
		{
			name:    "default route v4 rejected fail-closed",
			family:  extrasFamilyV4,
			content: "0.0.0.0/0\n",
			wantErr: errExtrasInvalidPrefix,
		},
		{
			name:    "default route v6 rejected fail-closed",
			family:  extrasFamilyV6,
			content: "::/0\n",
			wantErr: errExtrasInvalidPrefix,
		},
		{
			name:    "v6 in v4 file rejected",
			family:  extrasFamilyV4,
			content: "2001:db8::/32\n",
			wantErr: errExtrasFamilyMismatch,
		},
		{
			name:    "v4 in v6 file rejected",
			family:  extrasFamilyV6,
			content: "198.51.100.0/26\n",
			wantErr: errExtrasFamilyMismatch,
		},
		{
			name:    "valid v6 prefix accepted",
			family:  extrasFamilyV6,
			content: "2001:db8::/32\n",
			want:    []string{"2001:db8::/32"},
		},
		{
			name:    "unknown family yields family mismatch",
			family:  99,
			content: "198.51.100.0/26\n",
			wantErr: errExtrasFamilyMismatch,
		},
		{
			name:    "missing file errors out",
			family:  extrasFamilyV4,
			path:    "<missing>",
			wantErr: os.ErrNotExist,
		},
		{
			name:    "UTF-8 BOM at file start is stripped",
			family:  extrasFamilyV4,
			content: "\xef\xbb\xbf198.51.100.0/26\n",
			want:    []string{docExtraA},
		},
		{
			name:    "CRLF line endings tolerated",
			family:  extrasFamilyV4,
			content: "198.51.100.0/26\r\n198.51.100.64/26\r\n",
			want:    []string{docExtraA, docExtraB},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			path := c.path
			switch path {
			case "<unset>":
				path = ""
			case "<missing>":
				path = filepath.Join(t.TempDir(), "missing-extras.list")
			case "":
				path = writeTempExtras(t, c.content)
			}

			got, err := loadExtras(path, c.family)

			if c.wantErr != nil {
				if err == nil {
					t.Fatalf("expected error matching %v, got nil (out=%v)", c.wantErr, got)
				}
				if !errors.Is(err, c.wantErr) {
					t.Fatalf("expected error matching %v, got %v", c.wantErr, err)
				}

				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			gotStrs := make([]string, len(got))
			for i, p := range got {
				gotStrs[i] = p.String()
			}
			if !equalStringSlices(gotStrs, c.want) {
				t.Errorf("got %v, want %v", gotStrs, c.want)
			}
		})
	}
}

func TestLoadExtras_BoundsTooLarge(t *testing.T) {
	t.Parallel()

	tooBig := writeTempExtras(t, strings.Repeat("# pad\n", (extrasMaxFileBytes/6)+1))
	_, err := loadExtras(tooBig, extrasFamilyV4)
	if !errors.Is(err, errExtrasTooLarge) {
		t.Fatalf("expected errExtrasTooLarge, got %v", err)
	}

	padded := strings.Repeat("# pad\n", 1000) + docExtraA + "\n"
	okFile := writeTempExtras(t, padded)
	got, err := loadExtras(okFile, extrasFamilyV4)
	if err != nil {
		t.Fatalf("padded valid file: unexpected error %v", err)
	}
	if len(got) != 1 || got[0].String() != docExtraA {
		t.Errorf("padded valid file: got %v, want [%s]", got, docExtraA)
	}
}

func TestLoadExtras_BoundsLineTooLong(t *testing.T) {
	t.Parallel()

	longLine := "# " + strings.Repeat("x", extrasMaxLineBytes) + "\n"
	path := writeTempExtras(t, longLine)
	_, err := loadExtras(path, extrasFamilyV4)
	if !errors.Is(err, errExtrasLineTooLong) {
		t.Fatalf("expected errExtrasLineTooLong, got %v", err)
	}
}

func TestAggregate_AbsorbsExtras(t *testing.T) {
	t.Parallel()

	ripe := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/24"),
		netip.MustParsePrefix("10.0.1.0/24"),
	}
	extrasFile := writeTempExtras(t, "10.0.0.0/24\n10.0.2.0/24\n")

	extras, err := loadExtras(extrasFile, extrasFamilyV4)
	if err != nil {
		t.Fatalf("loadExtras: %v", err)
	}

	combined := append([]netip.Prefix{}, ripe...)
	combined = append(combined, extras...)
	agg := aggregate(combined)

	got := make([]string, len(agg))
	for i, p := range agg {
		got[i] = p.String()
	}
	want := []string{"10.0.0.0/23", mergeB}
	if !equalStringSlices(got, want) {
		t.Errorf("aggregate(combined) = %v, want %v", got, want)
	}
}

func writeTempExtras(t *testing.T, content string) string {
	t.Helper()

	f, err := os.CreateTemp(t.TempDir(), "extras-*.list")
	if err != nil {
		t.Fatalf("create temp: %v", err)
	}
	defer func() { _ = f.Close() }()

	_, err = f.WriteString(content)
	if err != nil {
		t.Fatalf("write temp: %v", err)
	}

	return f.Name()
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}

	return true
}

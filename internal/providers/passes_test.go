package providers

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
	"weak"

	"github.com/ioplane/georoute/internal/provenance"
)

func closePasses(t *testing.T, passes *Passes) {
	t.Helper()
	if err := passes.Close(); err != nil {
		t.Error(err)
	}
}

func TestReplayReleasesParsedSnapshots(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "rir")
	row := "ripencc|UZ|asn|64496|1|20200101|allocated\n"
	if err := os.WriteFile(path, []byte(row), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &Fetcher{Passes: &Passes{}}
	t.Cleanup(func() { closePasses(t, f.Passes) })
	var last weak.Pointer[Snapshot]
	parse := func(r io.Reader) (*Snapshot, error) {
		snap, err := parseRIRDelegated(r, "UZ", f.Passes)
		last = weak.Make(snap)

		return snap, err
	}
	sub, err := fetchParsed(t.Context(), f, RequestSpec{URLOrPath: path}, OpenMaybeGzipFile, parse)
	if err != nil {
		t.Fatal(err)
	}
	merged := NewSnapshot()
	merged.Merge(sub)
	runtime.GC()
	if last.Value() != nil || merged.ASNs[64496].Country != "UZ" {
		t.Fatal("first pass retained the source snapshot or lost its ASN")
	}
	first := last
	if err = f.Passes.Replay(t.Context()); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	if last == first || last.Value() != nil {
		t.Fatal("replay skipped parsing or retained its result")
	}
	runtime.KeepAlive(f)
}

func TestDBIPReplayLeavesDiscoverySnapshotUnchanged(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := DBIPConfig{
		ASNURL:        filepath.Join(dir, "asn.csv"),
		CountryURL:    filepath.Join(dir, "country.csv"),
		TargetCountry: "UZ",
	}
	const span = "192.0.2.0,192.0.2.255,"
	if err := os.WriteFile(cfg.ASNURL, []byte(span+"64496,Example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.CountryURL, []byte(span+"UZ\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	seen := 0
	passes := &Passes{Observe: func(provenance.Observation) error {
		seen++

		return nil
	}}
	t.Cleanup(func() { closePasses(t, passes) })
	snap, err := FetchDBIP(t.Context(), &Fetcher{Passes: passes}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = passes.Replay(t.Context()); err != nil {
		t.Fatal(err)
	}
	if seen != 2 || snap.observed != 1 || snap.ASNs[64496].Org != "Example" {
		t.Fatalf("observations=%d, discovery=%+v", seen, snap)
	}
}

func TestIPInfoJSONLRecordWindow(t *testing.T) {
	t.Parallel()
	const row = `{"network":"192.0.2.0/24","country":"UZ"}`
	exact := row + strings.Repeat(" ", (64<<10)-len(row))
	for _, end := range []string{"", "\n", "\r\n"} {
		if _, err := ParseIPInfoJSONL(strings.NewReader(exact+end), "UZ"); err != nil {
			t.Fatalf("exact record with %q: %v", end, err)
		}
		snap, err := ParseIPInfoJSONL(strings.NewReader(exact+" "+end), "UZ")
		if !errors.Is(err, ErrFormat) || snap != nil {
			t.Fatalf("oversized record with %q: %v", end, err)
		}
	}
}

func TestStreamingCSVRecordWindow(t *testing.T) {
	t.Parallel()
	const limit = 64 << 10
	exact := strings.Repeat("a", limit-1) + "\n"
	input := strings.NewReader("header\n" + exact + strings.Repeat("b", 2*limit))
	cr := NewStreamingCSVReader(input)
	for _, size := range []int{len("header"), limit - 1} {
		rec, err := cr.Read()
		if err != nil || len(rec) != 1 || len(rec[0]) != size {
			t.Fatalf("expected field of length %d, got %v", size, err)
		}
	}
	rec, err := cr.Read()
	if !errors.Is(err, ErrFormat) || rec != nil || input.Len() != limit-1 {
		t.Fatalf("oversized record: %d fields, %d bytes unread, %v", len(rec), input.Len(), err)
	}
}

func TestStreamingCSVBlankLines(t *testing.T) {
	t.Parallel()
	const limit = 64 << 10
	field := strings.Repeat("a", limit-1)
	for name, blank := range map[string]string{
		"LF":   "\n",
		"CRLF": "\r\n",
		"long": strings.Repeat("\r\n", limit),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			input := blank + field + "\n" + blank + field + "\n"
			cr := NewStreamingCSVReader(strings.NewReader(input))
			for range 2 {
				rec, err := cr.Read()
				if err != nil || len(rec) != 1 || rec[0] != field {
					t.Fatalf("expected exact-size record after blank lines: %v", err)
				}
			}
			if _, err := cr.Read(); !errors.Is(err, io.EOF) {
				t.Fatalf("expected EOF: %v", err)
			}
		})
	}
}

func TestStreamingCSVBlankLineLimits(t *testing.T) {
	t.Parallel()
	const quoted = "\"a\n\r\n"
	input := quoted + strings.Repeat("b", maxCSVRecordBytes-len(quoted)-1) + "\"\n"
	cr := NewStreamingCSVReader(strings.NewReader(input))
	if rec, err := cr.Read(); !errors.Is(err, ErrFormat) || rec != nil {
		t.Fatalf("quoted blank line escaped the record limit: %v", err)
	}
	cr = NewStreamingCSVReader(strings.NewReader("\r\n\n"))
	cr.input.N = 3
	if rec, err := cr.Read(); !errors.Is(err, ErrFormat) || rec != nil {
		t.Fatalf("blank lines escaped the stream limit: %v", err)
	}
	cr = NewStreamingCSVReader(io.MultiReader(strings.NewReader("\n"), iotest.ErrReader(io.ErrUnexpectedEOF)))
	if rec, err := cr.Read(); !errors.Is(err, io.ErrUnexpectedEOF) || rec != nil {
		t.Fatalf("lost error after blank line: %v", err)
	}
}

func TestCatalogJSONObjectLimit(t *testing.T) {
	t.Parallel()
	const (
		limit = 64 << 10
		start = `{"asn":64496,"org":"`
		end   = `"}`
	)
	for index, before := range []string{"[\n  ", "[\n  {\"asn\":64497} \n,\r\n\t  "} {
		for _, size := range []int{limit - 1, limit, limit + 1} {
			org := strings.Repeat("a", size-len(start)-len(end))
			input := before + start + org + end + "\n]"
			snap, err := ParseASNCatalogJSON(strings.NewReader(input))
			if size > limit {
				if !errors.Is(err, ErrFormat) || snap != nil {
					t.Fatalf("index=%d size=%d: expected rejection, got %v", index, size, err)
				}

				continue
			}
			if err != nil || snap == nil || snap.ASNs[64496].Org != org || len(snap.ASNs) != index+1 {
				t.Fatalf("index=%d size=%d: missing or incomplete record: %v", index, size, err)
			}
		}
	}
}

func TestCatalogLongSeparators(t *testing.T) {
	t.Parallel()
	space := strings.Repeat(" \r\n\t", (64<<10)/4+1)
	raw := "[" + space + `{"asn":64496},` + space + `{"asn":64497}]`
	snap, err := ParseASNCatalogJSON(strings.NewReader(raw))
	if err != nil || len(snap.ASNs) != 2 {
		t.Fatalf("catalog with long separators: %v, %v", snap, err)
	}
	for _, invalid := range []string{
		`[{"asn":64496}` + space + `{"asn":64497}]`,
		`[{"asn":64496},` + space + `,{"asn":64497}]`,
		`[{"asn":64496},` + space + `null]`,
		`[{"asn":64496}]` + space + `[]`,
		`[{"asn":64496,"org":` + space + `"example"}]`,
	} {
		if got, parseErr := ParseASNCatalogJSON(strings.NewReader(invalid)); !errors.Is(parseErr, ErrFormat) || got != nil {
			t.Fatalf("invalid catalog accepted: %v, %v", got, parseErr)
		}
	}
}

func TestCatalogSubset(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"asns.csv": "asn,country,provider_type\n64496,DE,cdn\n64497,DE,isp\n64496,UZ,isp\n",
		"asns.json": `[{"asn":64496,"country":"DE","provider_type":"cdn"},` +
			`{"asn":64497,"country":"DE","provider_type":"isp"},{"asn":64496,"country":"UZ","provider_type":"isp"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			src := filepath.Join(t.TempDir(), name)
			if err := os.WriteFile(src, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			keep := func(_ uint32, cc string) bool { return cc == "UZ" }
			got, err := FetchCatalogSubset(t.Context(), &Fetcher{}, src, 0, keep)
			if err != nil || len(got.ASNs) != 1 || !got.ASNs[64496].ProviderConflict {
				t.Fatalf("expected only the target ASN with a conflict, got %+v, %v", got, err)
			}
		})
	}
}

func TestReplayStopsOnConsumerError(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "geo.csv")
	if err := os.WriteFile(path, []byte("192.0.2.0/24,UZ\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &Fetcher{Passes: &Passes{Observe: func(provenance.Observation) error { return nil }}}
	t.Cleanup(func() { closePasses(t, f.Passes) })
	if err := f.Parse(t.Context(), RequestSpec{URLOrPath: path}); !errors.Is(err, ErrConfig) {
		t.Fatalf("missing validator: %v", err)
	}
	snap, err := FetchGeofeeds(t.Context(), f, GeofeedConfig{TargetCountry: "UZ", Sources: []string{path}})
	if err != nil || len(snap.Observations) != 0 {
		t.Fatalf("unexpected first pass: %+v, %v", snap, err)
	}
	f.Passes.Observe = func(provenance.Observation) error { return io.ErrClosedPipe }
	if err = f.Passes.Replay(t.Context()); !errors.Is(err, io.ErrClosedPipe) || len(snap.Observations) != 0 {
		t.Fatalf("replay published %+v, error %v", snap, err)
	}
}

func TestRemoteReplayCancellation(t *testing.T) {
	t.Parallel()
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		err := replayError(errors.Join(cause, errors.New("private input")))
		if !errors.Is(err, cause) || strings.Contains(err.Error(), "private input") {
			t.Fatalf("unexpected replay error: %v", err)
		}
	}
}

func TestTransientSnapshotMutation(t *testing.T) {
	t.Parallel()
	for _, first := range []bool{true, false} {
		t.Run(map[bool]string{true: "discovery", false: "replay"}[first], func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "input")
			data := bytes.Repeat([]byte("A"), 256<<10)
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			change := first
			ran := false
			spec := RequestSpec{URLOrPath: path, Validate: func(r *io.SectionReader) error {
				if !change {
					_, copyErr := io.Copy(io.Discard, r)

					return copyErr
				}
				if _, readErr := io.CopyN(io.Discard, r, 1); readErr != nil {
					t.Fatal(readErr)
				}
				changed := bytes.Clone(data)
				changed[len(data)-1] = 'B'
				if writeErr := os.WriteFile(path, changed, 0o600); writeErr != nil {
					t.Fatal(writeErr)
				}
				rest, readErr := io.ReadAll(r)
				if readErr != nil || !bytes.Equal(rest, changed[1:]) {
					t.Fatalf("mutation not observed: %v", readErr)
				}
				if writeErr := os.WriteFile(path, data, 0o600); writeErr != nil {
					t.Fatal(writeErr)
				}
				if timeErr := os.Chtimes(path, info.ModTime(), info.ModTime()); timeErr != nil {
					t.Fatal(timeErr)
				}
				ran = true

				return nil
			}}
			f := Fetcher{Passes: &Passes{}}
			t.Cleanup(func() { closePasses(t, f.Passes) })
			err = f.Parse(t.Context(), spec)
			if !first && err == nil {
				change = true
				err = f.Passes.Replay(t.Context())
			}
			if !ran || !errors.Is(err, ErrFormat) {
				t.Fatalf("transient mutation accepted: %v", err)
			}
		})
	}
}

func TestAdapterSnapshotReplacement(t *testing.T) {
	t.Parallel()
	const span = "3221225984,3221226239,"
	for name, data := range map[string][]byte{
		"geo":            []byte("192.0.2.0/24,UZ\n"),
		"info.jsonl":     []byte(`{"network":"192.0.2.0/24","country":"UZ"}`),
		"info.gz":        gzipBytes(t, "network,country_code\n192.0.2.0/24,UZ\n"),
		"db.zip":         zipSingleCSV(t, "db.csv", span+"UZ,Example\n"),
		"proxy.zip":      zipSingleCSV(t, "proxy.csv", span+"VPN,UZ,Example\n"),
		"locate.zip":     zipSingleCSV(t, "geo.csv", "192.0.2.0/24,AS,UZ\n"),
		"locate-asn.csv": []byte("192.0.2.0/24,64496,UZ,,Example\n"),
		"country.csv":    []byte("192.0.2.0,192.0.2.255,UZ\n"),
		"dbip":           []byte("192.0.2.0,192.0.2.255,64496,Example\n"),
		"asn.csv":        []byte("asn,country,provider_type\n64496,UZ,isp\n"),
		"asn.json":       []byte(`[{"asn":64496,"country":"UZ"}]`),
		"vrp":            []byte(`{"roas":[{"prefix":"192.0.2.0/24","asn":64496}]}`),
		"rir":            []byte("ripencc|UZ|ipv4|192.0.2.0|256|20200101|assigned\n"),
		"rib":            buildMRTEntries(netip.MustParsePrefix("192.0.2.0/24"), mrtASPath(64496)),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), name)
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			passes := &Passes{
				Observe: func(provenance.Observation) error { return nil },
				Route:   func(provenance.DFZRoute) error { return nil },
			}
			t.Cleanup(func() { closePasses(t, passes) })
			if err := fetchFixture(t, &Fetcher{Passes: passes}, name, path, 0); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path, path+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := passes.Replay(t.Context()); !errors.Is(err, ErrFormat) {
				t.Fatalf("accepted replaced %s: %v", name, err)
			}
		})
	}
}

func TestRandomAccessSnapshotMutation(t *testing.T) {
	t.Parallel()
	data := make([]byte, blobBlockSize+1)
	source := io.NewSectionReader(bytes.NewReader(data), 0, int64(len(data)))
	digest, err := parseSnapshot(source, func(r *io.SectionReader) error {
		var one [1]byte
		if _, readErr := r.ReadAt(one[:], blobBlockSize); readErr != nil {
			t.Fatal(readErr)
		}
		data[0] = 1
		_, readErr := r.ReadAt(one[:], 0)
		data[0] = 0
		if !errors.Is(readErr, ErrFormat) {
			t.Fatalf("expected rejected block: %v", readErr)
		}
		// A ZIP reader may retry a lookup after a failed probe.
		if _, retryErr := r.ReadAt(one[:], blobBlockSize); !errors.Is(retryErr, ErrFormat) {
			t.Fatalf("accepted retry after changed block: %v", retryErr)
		}

		return nil
	})
	if !errors.Is(err, ErrFormat) || digest != nil {
		t.Fatalf("accepted changed archive block: %x %v", digest, err)
	}
}

func TestLocalReservationPrecedesFirstParse(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "geo.csv")
	if err := os.WriteFile(path, []byte("192.0.2.0/24,UZ\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	f := Fetcher{Passes: &Passes{Observe: func(provenance.Observation) error { return nil }}}
	t.Cleanup(func() { closePasses(t, f.Passes) })
	if err = f.ReserveLocal(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, []byte("192.0.2.0/24,DE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	snap, err := FetchGeofeeds(t.Context(), &f, GeofeedConfig{TargetCountry: "UZ", Sources: []string{path}})
	if !errors.Is(err, ErrFormat) || snap != nil {
		t.Fatalf("accepted replacement before first parse: %v, %v", snap, err)
	}
}

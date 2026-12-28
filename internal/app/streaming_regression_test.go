package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/provenance"
	"github.com/ioplane/georoute/internal/providers"
)

func geofeedFlags(t *testing.T) Flags {
	t.Helper()
	f := Flags{Country: "UZ", Source: SourceMulti, Target: TargetFile, TargetMode: TargetModeRender}
	f.TargetOutput = filepath.Join(t.TempDir(), "routes")
	f.Multi.Sources = providerGeofeed
	f.Multi.SourcesCacheDir = t.TempDir()
	f.Multi.GeofeedSources = writeConflictCSV(t, "192.0.2.0/24,UZ\n")
	f.ApplyDefaults()

	return f
}

func TestFileOutputBounded(t *testing.T) {
	t.Parallel()
	const line = "192.0.2.128/25"
	prefix := netip.MustParsePrefix(line)
	out := multiOutput{target: TargetFile}
	file, err := os.CreateTemp(t.TempDir(), "candidate-*")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	out.startFile(file)
	expected := sha256.New()
	for i := range outputWindow/(len(line)+1) + 2 {
		if err = out.stage("", prefix); err != nil {
			t.Fatal(err)
		}
		if i != 0 {
			if _, err = expected.Write([]byte{'\n'}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err = io.WriteString(expected, line); err != nil {
			t.Fatal(err)
		}
	}
	if info, statErr := file.Stat(); statErr != nil || info.Size() < outputWindow {
		t.Fatalf("window not staged: %v, %v", info, statErr)
	}
	if out.lines.Size() != runBuffer || len(out.sample) != previewLines*(len(line)+1)-1 ||
		len(out.covers.v4)+len(out.covers.v6) != 0 {
		t.Fatal("unbounded output retention")
	}
	if err = out.flushFile(true); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.digest.Sum(nil), expected.Sum(nil)) {
		t.Fatal("incorrect candidate digest")
	}
	if err = out.verifyFile(t.Context(), file); err != nil {
		t.Fatal(err)
	}
	if _, err = expected.Write([]byte{'\n'}); err != nil {
		t.Fatal(err)
	}
	got := sha256.New()
	if err = copyCandidate(t.Context(), got, file); err != nil || !bytes.Equal(got.Sum(nil), expected.Sum(nil)) {
		t.Fatalf("incorrect published bytes: %v", err)
	}
}

func TestFileStageFailure(t *testing.T) {
	t.Parallel()
	f := geofeedFlags(t)
	const previous = "198.51.100.0/24\n"
	if err := os.WriteFile(f.TargetOutput, []byte(previous), 0o600); err != nil {
		t.Fatal(err)
	}
	c := newMultiCycle(f, &providers.Fetcher{}, discardLogger(), nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := c.stageFile(ctx, func(file *os.File) error {
		if _, writeErr := file.WriteString("192.0.2.0/24\n"); writeErr != nil {
			return writeErr
		}
		cancel()

		return nil
	}, nil, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled publication: %v", err)
	}
	if got, readErr := os.ReadFile(f.TargetOutput); readErr != nil || string(got) != previous {
		t.Fatalf("previous output changed: %q, %v", got, readErr)
	}
	if entries, readErr := os.ReadDir(filepath.Dir(f.TargetOutput)); readErr != nil || len(entries) != 1 {
		t.Fatalf("staging leak: %v, %v", entries, readErr)
	}
	c.flags.DryRun = true
	if err = c.stageFile(t.Context(), func(file *os.File) error {
		if file != nil {
			t.Fatal("dry run created a candidate")
		}

		return nil
	}, nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestFileStageRejectsReplacedParent(t *testing.T) {
	t.Parallel()
	f := geofeedFlags(t)
	dir := filepath.Dir(f.TargetOutput)
	moved := filepath.Join(t.TempDir(), "moved")
	const previous = "198.51.100.0/24\n"
	if err := os.WriteFile(f.TargetOutput, []byte(previous), 0o600); err != nil {
		t.Fatal(err)
	}
	c := newMultiCycle(f, &providers.Fetcher{}, discardLogger(), nil)
	err := c.stageFile(t.Context(), func(file *os.File) error {
		if _, writeErr := file.WriteString("192.0.2.0/24\n"); writeErr != nil {
			return writeErr
		}
		if moveErr := os.Rename(dir, moved); moveErr != nil {
			return moveErr
		}

		return os.Mkdir(dir, 0o700)
	}, nil, nil)
	if !errors.Is(err, fsio.ErrArtifact) {
		t.Fatalf("expected changed parent error, got %v", err)
	}
	assertMissing(t, f.TargetOutput)
	old := filepath.Join(moved, filepath.Base(f.TargetOutput))
	if got, readErr := os.ReadFile(old); readErr != nil || string(got) != previous {
		t.Fatalf("moved output changed: %q, %v", got, readErr)
	}
	if entries, readErr := os.ReadDir(moved); readErr != nil || len(entries) != 1 {
		t.Fatalf("staging leak: %v, %v", entries, readErr)
	}
}

func TestFileWriteFailure(t *testing.T) {
	t.Parallel()
	f := geofeedFlags(t)
	c := newMultiCycle(f, &providers.Fetcher{}, discardLogger(), nil)
	err := c.stageFile(t.Context(), func(file *os.File) error {
		out := multiOutput{target: TargetFile}
		out.startFile(file)
		if stageErr := out.stage("", netip.MustParsePrefix(testPrefix1)); stageErr != nil {
			return stageErr
		}
		if closeErr := file.Close(); closeErr != nil {
			return closeErr
		}
		flushErr := out.flushFile(true)
		if !errors.Is(flushErr, os.ErrClosed) {
			t.Errorf("expected flush failure, got %v", flushErr)
		}

		return flushErr
	}, nil, nil)
	if !errors.Is(err, os.ErrClosed) {
		t.Fatalf("failed write: %v", err)
	}
	assertMissing(t, f.TargetOutput)
}

func TestForeignVPNOverlap(t *testing.T) {
	t.Parallel()
	const row = "asn,country,provider_type,org,domain\n64496,DE,"
	for _, tc := range []struct {
		name    string
		catalog string
	}{
		{"explicit", "asn,country,provider_type\n64496,DE,vpn\n"},
		{"inferred", row + ",Tor,exit.example\n"},
		{"hosting", row + "hosting and cloud provider,Tor,exit.example\n"},
		{"technology", row + "computer and information technology,Tor,exit.example\n"},
		{"other", row + "other,Tor,exit.example\n"},
	} {
		for _, flag := range []string{"exclude-provider-types", "policy-by-provider"} {
			t.Run(tc.name+"/"+flag, func(t *testing.T) {
				t.Parallel()
				f := geofeedFlags(t)
				f.Multi.Sources = "ipinfo,geofeed"
				f.Multi.IPInfoURL = writeConflictCSV(t, "network,country_code,asn\n192.0.2.0/25,DE,64496\n")
				f.Multi.ASNCatalogSource = writeConflictCSV(t, tc.catalog)
				if flag == "policy-by-provider" {
					f.Multi.PolicyByProvider = true
				} else {
					f.Multi.ExcludeProviderTypes = "vpn"
				}
				assertUpperHalf(t, f)
			})
		}
	}
}

func assertUpperHalf(t *testing.T, f Flags) {
	t.Helper()
	if err := Run(t.Context(), f, "test", discardLogger(), nil); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(f.TargetOutput); err != nil || string(got) != "192.0.2.128/25\n" {
		t.Fatalf("unexpected cover: %q, %v", got, err)
	}
}

func TestOversizedProviderCSVRecord(t *testing.T) {
	t.Parallel()
	for name, field := range map[string]string{
		"plain":     strings.Repeat("a", 64<<10),
		"multiline": "\"" + strings.Repeat("line\n", 14000) + "\"",
	} {
		t.Run("dbip/"+name, func(t *testing.T) {
			t.Parallel()
			f := geofeedFlags(t)
			f.Multi.Sources = providerDBIP
			f.Multi.DBIPASNURL = writeConflictCSV(t, "192.0.2.0,192.0.2.255,64496,"+field+"\n")
			f.Multi.DBIPCountryURL = writeConflictCSV(t, "192.0.2.0,192.0.2.255,UZ\n")
			assertFormatErrorWithoutOutput(t, f, "oversized CSV")
		})
		t.Run("ipinfo/"+name, func(t *testing.T) {
			t.Parallel()
			f := geofeedFlags(t)
			f.Multi.Sources = providerIPInfo
			f.Multi.IPInfoURL = writeConflictCSV(t, "network,country_code,asn,as_name\n192.0.2.0/24,UZ,64496,"+field+"\n")
			assertFormatErrorWithoutOutput(t, f, "oversized CSV")
		})
	}
}

func TestUnselectedCatalogConflict(t *testing.T) {
	t.Parallel()
	const (
		vpn = "64496,DE,vpn\n"
		isp = "64496,DE,isp\n"
	)
	for _, rows := range []string{vpn + isp, isp + vpn} {
		f := geofeedFlags(t)
		f.Multi.PolicyByProvider = true
		f.Multi.ASNCatalogSource = writeConflictCSV(t, "asn,country,provider_type\n"+rows)
		assertProviderConflict(t, f, "64496")
	}
}

func TestOversizedCatalogRecord(t *testing.T) {
	t.Parallel()
	huge := strings.Repeat("a", 64<<10)
	for name, body := range map[string]string{
		"field.csv":   "asn,country,provider_type,org\n64496,DE,," + huge + "\n",
		"quoted.csv":  "asn,country,provider_type,org\n64496,DE,,\"" + strings.Repeat("line\n", 14000) + "\"\n",
		"string.json": `[{"asn":64496,"country":"DE","org":"` + huge + `"}]`,
		"key.json":    `[{"asn":64496,"country":"DE","` + huge + `":true}]`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := geofeedFlags(t)
			f.Multi.PolicyByProvider = true
			f.Multi.ASNCatalogSource = filepath.Join(t.TempDir(), name)
			if err := os.WriteFile(f.Multi.ASNCatalogSource, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			assertFormatErrorWithoutOutput(t, f, "ASN catalog")
		})
	}
}

func TestBlocklistSpillsDuringReplay(t *testing.T) {
	t.Parallel()
	f := geofeedFlags(t)
	path := writeConflictCSV(t, strings.Repeat("192.0.2.0/25\n", runRows/2))
	f.Multi.BlocklistSources = path + "," + path
	c := newMultiCycle(f, &providers.Fetcher{}, discardLogger(), nil)
	got := make(capturedCovers)
	c.output.emit = got.add
	spilled := false
	c.phase = func(phase string) {
		if phase == "replay" {
			spilled = len(c.store.runs) == 1 && len(c.store.rows) == 1
		}
	}
	err := c.run(t.Context(), []string{providerGeofeed}, "test")
	if err != nil || !spilled || c.blockCount != runRows || len(got[""]) != 1 ||
		got[""][0] != netip.MustParsePrefix("192.0.2.128/25") {
		t.Fatalf("spill=%t blocks=%d cover=%v: %v", spilled, c.blockCount, got, err)
	}
}

func TestIPIntelAggregatesBlocklistBeforeReplayLimit(t *testing.T) {
	t.Parallel()
	items := []ipintelPrefixItem{{Prefix: "192.0.2.0/24", Country: "UZ", Source: testSourceBGP, Policy: "201"}}
	blocks := make([]string, runRows+1)
	for i := range blocks {
		blocks[i] = "192.0.2.0/25"
	}
	srv := newFakeIPIntelServer(t, "tok", items, map[string][]string{testListDefault: blocks})
	f := Flags{
		Country:           "UZ",
		Source:            SourceIPIntel,
		IPIntelURL:        srv.server.URL,
		IPIntelCAFile:     srv.caFile,
		IPIntelTokenFile:  writeTokenFile(t, t.TempDir(), "tok"),
		IPIntelBlocklists: testListDefault,
		Target:            TargetFile,
		TargetMode:        TargetModeRender,
		TargetOutput:      filepath.Join(t.TempDir(), "routes"),
	}
	f.ApplyDefaults()
	t.Run("single", func(t *testing.T) {
		t.Parallel()
		assertUpperHalf(t, f)
	})
	t.Run("multi", func(t *testing.T) {
		t.Parallel()
		multi := f
		multi.Source = SourceMulti
		multi.Multi.Sources = providerIPIntel
		multi.Multi.SourcesCacheDir = t.TempDir()
		multi.TargetOutput = filepath.Join(t.TempDir(), "routes")
		assertUpperHalf(t, multi)
	})
}

func TestIPIntelBlockBudget(t *testing.T) {
	t.Parallel()
	items := []ipintelPrefixItem{{Prefix: testIPIntelV4, Country: "UZ", Source: testSourceBGP, Policy: "201"}}
	blocks := sparseIntelBlocks(runRows + 1)
	srv := newFakeIPIntelServer(t, "tok", items, map[string][]string{
		testListDefault: blocks[:runRows/2],
		"abuse+v1":      blocks[runRows/2:],
	})
	f := geofeedFlags(t)
	f.Multi.Sources = providerIPIntel
	f.IPIntelURL = srv.server.URL
	f.IPIntelCAFile = srv.caFile
	f.IPIntelTokenFile = writeTokenFile(t, t.TempDir(), "tok")
	f.IPIntelBlocklists = testBlocklists
	assertFormatErrorWithoutOutput(t, f, "ipintel blocklist limit exceeded")
}

func sparseIntelBlocks(count int) []string {
	blocks := make([]string, count)
	addr := netip.MustParseAddr("2001:db8::")
	for i := range blocks {
		blocks[i] = netip.PrefixFrom(addr, 128).String()
		addr = addr.Next().Next()
	}

	return blocks
}

func TestIPIntelBlockPagination(t *testing.T) {
	t.Parallel()
	blocks := sparseIntelBlocks(2*runRows + 1)
	blocks[0] = "192.0.2.0/25"
	second, third := "second", "third"
	first := ipintelBlocklistPage{Items: blocks[:runRows+1], Next: &second}
	t.Run("sparse", func(t *testing.T) {
		t.Parallel()
		page := ipintelBlocklistPage{Items: blocks[runRows+1:], Next: &third}
		f := pagedIntelFlags(t, first, page)
		assertFormatErrorWithoutOutput(t, f, "ipintel blocklist working limit exceeded")
	})
	t.Run("last-page-supernet", func(t *testing.T) {
		t.Parallel()
		page := ipintelBlocklistPage{Items: []string{"2001:db8::/32"}}
		assertUpperHalf(t, pagedIntelFlags(t, first, page))
	})
}

func pagedIntelFlags(t *testing.T, first, second ipintelBlocklistPage) Flags {
	t.Helper()
	items := []ipintelPrefixItem{{Prefix: "192.0.2.0/24", Country: "UZ", Source: testSourceBGP, Policy: "201"}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var response any
		switch r.URL.Path {
		case "/v1/prefixes":
			response = ipintelPrefixPage{Items: items}
		case "/v1/asns":
			response = ipintelBlocklistPage{Items: []string{}}
		case "/v1/blocklists":
			switch r.URL.Query().Get("cursor") {
			case "":
				response = first
			case *first.Next:
				response = second
			default:
				t.Error("requested another page after exceeding the working limit")
				w.WriteHeader(http.StatusBadRequest)

				return
			}
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)

			return
		}
		if err := json.NewEncoder(w).Encode(response); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	f := geofeedFlags(t)
	f.Multi.Sources = providerIPIntel
	f.Multi.AllowInsecureLoopback = true
	f.IPIntelURL = srv.URL
	f.IPIntelTokenFile = writeTokenFile(t, t.TempDir(), "tok")
	f.IPIntelBlocklists = testListDefault

	return f
}

func TestRIPEFallbackSnapshot(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"replace", "overwrite"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			f := geofeedFlags(t)
			f.CacheFile = filepath.Join(t.TempDir(), "ripe.gz")
			f.RetryAttempts = 1
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if _, err := os.Stat(f.CacheFile); err == nil {
					w.WriteHeader(http.StatusServiceUnavailable)

					return
				}
				if _, err := io.WriteString(w, minimalRipeBody); err != nil {
					t.Error(err)
				}
			}))
			defer srv.Close()
			f.FeedURL = srv.URL
			seed := newMultiCycle(f, &providers.Fetcher{}, discardLogger(), nil)
			t.Cleanup(func() {
				if closeErr := errors.Join(seed.passes.Close(), seed.rpki.Close()); closeErr != nil {
					t.Error(closeErr)
				}
			})
			if err := seed.collect(t.Context(), []string{providerRIPE}, "test"); err != nil {
				t.Fatal(err)
			}
			c := newMultiCycle(f, &providers.Fetcher{}, discardLogger(), nil)
			got := make(capturedCovers)
			c.output.emit = got.add
			c.phase = func(phase string) {
				if phase == "dfz" {
					changeCache(t, f.CacheFile, mode)
				}
			}
			err := c.run(t.Context(), []string{providerRIPE}, "test")
			if !errors.Is(err, providers.ErrFormat) || len(got) != 0 {
				t.Fatalf("changed cache produced %v: %v", got, err)
			}
		})
	}
}

func changeCache(t *testing.T, path, mode string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode == "replace" {
		if err = os.Rename(path, path+".old"); err != nil {
			t.Fatal(err)
		}
	} else {
		data[0] ^= 1
	}
	if err = os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
}

type cancelDuringSpill struct {
	context.Context

	store  *shardStore
	cancel context.CancelFunc
	size   int64
}

func (c *cancelDuringSpill) Err() error {
	if c.store.dir != "" && c.size == 0 {
		entries, err := os.ReadDir(c.store.dir)
		if err != nil {
			return err
		}
		if len(entries) == 1 {
			info, statErr := entries[0].Info()
			if statErr != nil {
				return statErr
			}
			c.size = info.Size()
			if c.size > 0 {
				c.cancel()
			}
		}
	}

	return c.Context.Err()
}

func TestCancelDuringSpill(t *testing.T) {
	t.Parallel()
	store := shardStore{base: t.TempDir(), rows: make([]shardRow, runRows)}
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx := &cancelDuringSpill{Context: parent, cancel: cancel, store: &store}
	const fullSize = runRows * int64(len(shardRow{}))
	if err := store.spill(ctx); !errors.Is(err, context.Canceled) || ctx.size <= 0 || ctx.size >= fullSize {
		t.Fatalf("canceled at %d bytes: %v", ctx.size, err)
	}
	if entries, err := os.ReadDir(store.dir); err != nil || len(entries) != 0 || len(store.runs) != 0 {
		t.Fatalf("partial run retained: %v, %v", entries, err)
	}
	if err := store.close(); err != nil {
		t.Fatal(err)
	}
	next := shardStore{base: store.base, rows: store.rows}
	if err := next.spill(ctx); !errors.Is(err, context.Canceled) || next.dir != "" {
		t.Fatalf("continued spill after cancellation: %q, %v", next.dir, err)
	}
}

func TestShardVRPDistinctOrigins(t *testing.T) {
	t.Parallel()
	const origins = 32
	m := shardMerger{limit: shardRows, store: &shardStore{}, output: &shardOutput{emit: capturedCovers{}.add}}
	m.opts.TargetCountry = "UZ"
	root := netip.MustParsePrefix("2001:db8::/32")
	for _, base := range []uint32{64496, 65536} {
		for i := range uint32(origins / 2) {
			for range shardRows / origins {
				for _, bits := range []byte{64, 48} {
					if err := m.accept(packRow(root, base+i, vrpID, bits)); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	}
	child := netip.MustParsePrefix("2001:db8:1::/64")
	if err := m.accept(packRow(child, 0, blockID, 0)); err != nil {
		t.Fatal(err)
	}
	if len(m.rows) != 1 || m.opts.VRPs.Len() != origins {
		t.Fatalf("rows=%d VRPs=%d", len(m.rows), m.opts.VRPs.Len())
	}
	for _, base := range []uint32{64496, 65536} {
		for i := range uint32(origins / 2) {
			if m.opts.VRPs.Validate(child, base+i) != provenance.RPKIValid {
				t.Fatalf("lost AS%d authorization", base+i)
			}
		}
	}
	if err := m.indexVRP(packRow(root, 65551, vrpID, 32), origins); err != nil {
		t.Fatal(err)
	}
	if err := m.indexVRP(packRow(child, 65551, vrpID, 64), origins); !errors.Is(err, providers.ErrFormat) {
		t.Fatalf("accepted excessive distinct authorizations: %v", err)
	}
}

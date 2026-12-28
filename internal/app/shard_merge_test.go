package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ioplane/georoute/internal/extras"
	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/provenance"
	"github.com/ioplane/georoute/internal/providers"
)

type capturedCovers map[provenance.Policy][]netip.Prefix

func (c capturedCovers) add(pol provenance.Policy, p netip.Prefix) error {
	c[pol] = append(c[pol], p)

	return nil
}

func assertCovers(t *testing.T, got capturedCovers, dropped int, want provenance.MergeResult) {
	t.Helper()
	expected := capturedCovers{"": slices.Concat(want.IPv4, want.IPv6)}
	policies := [...]provenance.Policy{
		provenance.Policy201, provenance.Policy202, provenance.Policy203,
	}
	if ps := slices.Concat(want.BlockedV4, want.BlockedV6); len(ps) > 0 {
		expected[provenance.PolicyBlock] = ps
	}
	for _, pol := range policies {
		if ps := slices.Concat(want.ByPolicyV4[pol], want.ByPolicyV6[pol]); len(ps) > 0 {
			expected[pol] = ps
		}
	}
	if len(expected[""]) == 0 {
		delete(expected, "")
	}
	if !reflect.DeepEqual(got, expected) || dropped != want.RPKIDropped {
		t.Fatalf("got %v dropped %d, want %v dropped %d", got, dropped, expected, want.RPKIDropped)
	}
}

func shardFixture(seed uint64) ([]provenance.Observation, []provenance.DFZRoute, []provenance.VRP, []netip.Prefix) {
	rng := rand.New(rand.NewPCG(seed, ^seed))
	obs := make([]provenance.Observation, 0, 94)
	routes := make([]provenance.DFZRoute, 0, 5)
	vrps := make([]provenance.VRP, 0, 5)
	blocks := make([]netip.Prefix, 0, 2)
	for family := range 2 {
		root := corpusPrefix(family, 0, 0)
		obs = append(obs,
			provenance.Observation{Prefix: root, Source: provenance.SourceRIR, Country: "UZ", OriginASN: 64496},
			provenance.Observation{Prefix: root, Source: provenance.SourceIPInfo, Country: "OT", OriginASN: 64497},
			provenance.Observation{Prefix: corpusPrefix(family, 64, 2), Source: provenance.SourceGeofeed, Country: "OT"},
			provenance.Observation{Prefix: corpusPrefix(family, 128, 1), Source: provenance.SourceDBIP, Country: "OT"},
		)
		routes = append(routes,
			provenance.DFZRoute{Prefix: root, OriginASN: 64497},
			provenance.DFZRoute{Prefix: root, OriginASN: 64496},
		)
		vrps = append(vrps,
			provenance.VRP{Prefix: root, ASN: 64496, MaxLength: uint8(root.Bits() + 8)},
			provenance.VRP{Prefix: corpusPrefix(family, 32, 4), MaxLength: uint8(root.Bits() + 4)},
		)
		blocks = append(blocks, corpusPrefix(family, 48, 4))
		policies := [...]provenance.Policy{
			provenance.Policy201, provenance.Policy202, provenance.Policy203, provenance.PolicyBlock,
		}
		classes := [...]provenance.ProviderType{provenance.ProviderCloud, provenance.ProviderCDN, provenance.ProviderISP}
		for i := range 40 {
			depth := 1 + rng.IntN(8)
			offset := rng.IntN(1<<depth) << (8 - depth)
			obs = append(obs, provenance.Observation{
				Prefix: corpusPrefix(family, offset, depth), Country: "UZ", Source: provenance.SourceGeofeed,
				Policy: policies[i%len(policies)], Provider: classes[rng.IntN(len(classes))], OriginASN: 64496 + rng.Uint32N(2),
			})
		}
	}
	outside := netip.MustParsePrefix("203.0.113.0/24")
	obs = append(obs, provenance.Observation{
		Prefix: outside, Country: "OT", Source: provenance.SourceIPInfo, OriginASN: 64497,
	})
	vrps = append(vrps, provenance.VRP{Prefix: outside, ASN: 64496, MaxLength: 24})
	other := netip.MustParsePrefix("198.51.100.0/25")
	obs = append(obs,
		provenance.Observation{Prefix: other, Country: "UZ", Source: provenance.SourceGeofeed, OriginASN: 64496},
		provenance.Observation{
			Prefix: netip.MustParsePrefix("198.51.100.0/24"), Country: "OT", Source: provenance.SourceIPInfo,
		},
	)
	routes = append(routes, provenance.DFZRoute{Prefix: other, OriginASN: 64496})
	obs = append(obs, obs[1], obs[1], obs[len(obs)-3])
	rng.Shuffle(len(obs), func(i, j int) { obs[i], obs[j] = obs[j], obs[i] })

	return obs, routes, vrps, blocks
}

func TestShardEquivalence(t *testing.T) {
	t.Parallel()
	for seed := range uint64(16) {
		for _, dfz := range []bool{false, true} {
			t.Run(fmt.Sprintf("seed=%d/dfz=%t", seed, dfz), func(t *testing.T) {
				t.Parallel()
				checkShards(t, seed, dfz)
			})
		}
	}
}

func checkShards(t *testing.T, seed uint64, dfz bool) {
	t.Helper()
	obs, routes, vrps, blocks := shardFixture(seed)
	checkShardMerge(t, MultiSourceFlags{RequireDFZAnnounced: dfz, PolicyByProvider: seed%2 == 0},
		obs, routes, vrps, blocks)
}

func TestShardInvalidVPNEquivalence(t *testing.T) {
	t.Parallel()
	for _, flags := range []MultiSourceFlags{{PolicyByProvider: true}, {ExcludeProviderTypes: "vpn"}} {
		for _, scenario := range []string{"crossing", "duplicate", "outside"} {
			t.Run(fmt.Sprintf("byProvider=%t/%s", flags.PolicyByProvider, scenario), func(t *testing.T) {
				t.Parallel()
				var obs []provenance.Observation
				vrps := make([]provenance.VRP, 0, 2)
				for family := range 2 {
					root := corpusPrefix(family, 0, 0)
					vrps = append(vrps, provenance.VRP{Prefix: root, ASN: 64496, MaxLength: uint8(root.Bits() + 8)})
					vpn := provenance.Observation{
						Prefix: corpusPrefix(family, 0, 1), Country: "UZ", Source: provenance.SourceIPInfo,
						OriginASN: 64497, Provider: provenance.ProviderVPN,
					}
					obs = append(obs, provenance.Observation{
						Prefix: corpusPrefix(family, 128, 1), Country: "UZ", Source: provenance.SourceRIR,
					})
					switch scenario {
					case "crossing":
						obs = append(obs, provenance.Observation{
							Prefix: corpusPrefix(family, 64, 2), Country: "UZ", Source: provenance.SourceRIR,
						})
					case "duplicate":
						obs = append(obs, vpn)
					case "outside":
						vpn.Country = "OT"
					}
					obs = append(obs, vpn)
				}
				checkShardMerge(t, flags, obs, nil, vrps, nil)
			})
		}
	}
}

func checkShardMerge(t *testing.T, flags MultiSourceFlags, obs []provenance.Observation,
	routes []provenance.DFZRoute, vrps []provenance.VRP, blocks []netip.Prefix,
) {
	t.Helper()
	table, err := provenance.NewVRPTable(vrps)
	if err != nil {
		t.Fatal(err)
	}
	flags.RPKIVRPSource = "vrps"
	c := newMultiCycle(Flags{Country: "UZ", Multi: flags}, &providers.Fetcher{}, discardLogger(), nil)
	if err = c.configureMerge(); err != nil {
		t.Fatal(err)
	}
	excluded, err := parseExcludedProviders(flags.ExcludeProviderTypes)
	if err != nil {
		t.Fatal(err)
	}
	opts := provenance.MergeOptions{
		TargetCountry: "UZ", VRPs: table, RejectRPKIInvalid: true,
		DFZAnnounced: routes, RequireDFZAnnounced: flags.RequireDFZAnnounced, AdditionalExclusions: blocks,
		AssignPolicyByProvider: flags.PolicyByProvider, ExcludedProviderTypes: excluded,
	}
	want, err := provenance.Merge(obs, opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range obs {
		if err = c.discover(o); err != nil {
			t.Fatal(err)
		}
	}
	c.target.seal()
	for _, o := range obs {
		if err = c.observe(t.Context(), o); err != nil {
			t.Fatal(err)
		}
	}
	c.accounting.seal()
	for _, route := range routes {
		if err = c.route(t.Context(), route); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range vrps {
		if err = c.vrp(t.Context(), v); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range blocks {
		if err = c.store.add(t.Context(), packRow(p, 0, blockID, 0)); err != nil {
			t.Fatal(err)
		}
	}
	for _, limit := range []int{1, 7, shardRows} {
		got := make(capturedCovers)
		m := shardMerger{store: &c.store, limit: limit, opts: c.opts, output: &shardOutput{emit: got.add}}
		if err = m.merge(t.Context()); err != nil {
			t.Fatal(err)
		}
		assertCovers(t, got, m.dropped, want)
	}
	if c.store.dir != "" {
		t.Fatal("small merge spilled to disk")
	}
}

func TestStreamingSpillMatchesMerge(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "geo.csv")
	var body strings.Builder
	body.WriteString("network,country_code,asn\n")
	for i := range runRows + 1 {
		if _, err := fmt.Fprintf(&body, "2001:db8::%x:%x/128,UZ,64496\n", i>>16, i&65535); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, []byte(body.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	ref, err := providers.ParseIPInfoCSV(strings.NewReader(body.String()), "UZ")
	if err != nil {
		t.Fatal(err)
	}
	want, err := provenance.Merge(ref.Observations, provenance.MergeOptions{TargetCountry: "UZ"})
	if err != nil {
		t.Fatal(err)
	}
	got := make(capturedCovers)
	f := Flags{Country: "UZ", Multi: MultiSourceFlags{IPInfoURL: path}}
	c := newMultiCycle(f, &providers.Fetcher{}, discardLogger(), nil)
	c.output.emit = got.add
	if err = c.run(t.Context(), []string{providerIPInfo}, "test"); err != nil {
		t.Fatal(err)
	}
	assertCovers(t, got, c.dropped, want)
	if _, err = os.Stat(c.store.dir); c.store.dir == "" || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("spill directory %q: %v", c.store.dir, err)
	}
}

func TestReplayRejectsMutation(t *testing.T) {
	t.Parallel()
	for _, replace := range []bool{false, true} {
		t.Run(fmt.Sprintf("replace=%t", replace), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := filepath.Join(dir, "geo.csv")
			data := []byte("network,country_code\n192.0.2.0/24,UZ\n")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			f := Flags{Country: "UZ", Multi: MultiSourceFlags{IPInfoURL: path}}
			c := newMultiCycle(f, &providers.Fetcher{}, discardLogger(), nil)
			got := make(capturedCovers)
			c.output.emit = got.add
			c.phase = func(name string) {
				if name != "dfz" {
					return
				}
				if replace {
					if moveErr := os.Rename(path, filepath.Join(dir, "old")); moveErr != nil {
						t.Fatal(moveErr)
					}
				} else {
					data = bytes.ReplaceAll(data, []byte("UZ"), []byte("DE"))
				}
				if writeErr := os.WriteFile(path, data, 0o600); writeErr != nil {
					t.Fatal(writeErr)
				}
				if timeErr := os.Chtimes(path, info.ModTime(), info.ModTime()); timeErr != nil {
					t.Fatal(timeErr)
				}
			}
			err = c.run(t.Context(), []string{providerIPInfo}, "test")
			if !errors.Is(err, providers.ErrFormat) || len(got) != 0 {
				t.Fatalf("mutation published %v, error %v", got, err)
			}
		})
	}
}

func TestProfileCorpusEquivalence(t *testing.T) {
	t.Parallel()
	scale := smokeScale()
	dir := writeCorpus(t, scale)
	f := Flags{Country: "UZ"}
	f.Multi.IPInfoURL = filepath.Join(dir, "geo.gz")
	f.Multi.RIRSources = filepath.Join(dir, "rir")
	f.Multi.ASNCatalogSource = filepath.Join(dir, "asns.json")
	f.Multi.BlocklistSources = filepath.Join(dir, "block")
	f.Multi.MRTSources = filepath.Join(dir, "rib.gz")
	f.Multi.RPKIVRPSource = filepath.Join(dir, "vrps.gz")
	f.Multi.PolicyByProvider = true
	ctx := t.Context()
	fetcher := &providers.Fetcher{}
	snap, err := providers.FetchASNCatalog(ctx, fetcher, f.Multi.ASNCatalogSource, 0)
	if err != nil {
		t.Fatal(err)
	}
	geo, err := providers.FetchIPInfo(ctx, fetcher, providers.IPInfoConfig{
		TargetCountry: f.Country, URLOrPath: f.Multi.IPInfoURL,
	})
	if err != nil {
		t.Fatal(err)
	}
	snap.Merge(geo)
	rir, _, err := ingestRIRProvider(ctx, f, fetcher, f.Country)
	if err != nil {
		t.Fatal(err)
	}
	snap.Merge(rir)
	mrt, _, err := ingestMRTProvider(ctx, f, fetcher, f.Country, snap)
	if err != nil {
		t.Fatal(err)
	}
	snap.Merge(mrt)
	blocks, err := extras.ReadCanonicalCIDRs(f.Multi.BlocklistSources)
	if err != nil {
		t.Fatal(err)
	}
	table, err := providers.FetchVRPTable(ctx, fetcher, f.Multi.RPKIVRPSource, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i, o := range snap.Observations {
		if o.Provider == "" || o.Provider == provenance.ProviderUnknown {
			snap.Observations[i].Provider = snap.ASNs[o.OriginASN].Provider
		}
	}
	for _, dfz := range []bool{false, true} {
		f.Multi.RequireDFZAnnounced = dfz
		want, mergeErr := provenance.Merge(snap.Observations, provenance.MergeOptions{
			TargetCountry: f.Country, VRPs: table, RejectRPKIInvalid: true, AssignPolicyByProvider: true,
			AdditionalExclusions: blocks, DFZAnnounced: snap.DFZRoutes, RequireDFZAnnounced: dfz,
		})
		if mergeErr != nil {
			t.Fatal(mergeErr)
		}
		got := make(capturedCovers)
		c := newMultiCycle(f, fetcher, discardLogger(), nil)
		c.output.emit = got.add
		if err = c.run(ctx, []string{providerMRT, providerIPInfo, providerRIR}, "test"); err != nil {
			t.Fatal(err)
		}
		assertCovers(t, got, c.dropped, want)
	}
}

func TestShardTemplateLimit(t *testing.T) {
	t.Parallel()
	store := shardStore{
		ids:       make(map[provenance.Observation]uint16),
		templates: make([]provenance.Observation, math.MaxUint16, math.MaxUint16+1),
	}
	o := provenance.Observation{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Country: "UZ"}
	if err := store.observe(t.Context(), o); err != nil {
		t.Fatal(err)
	}
	if id := store.ids[provenance.Observation{Country: "UZ"}]; id != math.MaxUint16 {
		t.Fatalf("last template ID = %d, want %d", id, math.MaxUint16)
	}
	o.Country = "DE"
	if err := store.observe(t.Context(), o); !errors.Is(err, providers.ErrFormat) {
		t.Fatalf("template overflow returned %v", err)
	}
	if len(store.ids) != 1 || len(store.templates) != math.MaxUint16+1 || len(store.rows) != 1 {
		t.Fatal("template overflow mutated the store")
	}
}

func TestShardReadFailure(t *testing.T) {
	t.Parallel()
	for _, truncate := range []bool{false, true} {
		t.Run(fmt.Sprintf("truncate=%t", truncate), func(t *testing.T) {
			t.Parallel()
			var store shardStore
			t.Cleanup(func() {
				if err := store.close(); err != nil {
					t.Error(err)
				}
			})
			p := netip.MustParsePrefix("192.0.2.0/24")
			for range runBuffer {
				if err := store.add(t.Context(), packRow(p, 0, blockID, 0)); err != nil {
					t.Fatal(err)
				}
			}
			if err := store.spill(t.Context()); err != nil {
				t.Fatal(err)
			}
			file := store.runs[0].file
			for path, perm := range map[string]os.FileMode{store.dir: 0o700, file.Name(): 0o600} {
				info, err := os.Stat(path)
				if err != nil || info.Mode().Perm() != perm {
					t.Fatalf("permissions for %s: %v, %v", path, info, err)
				}
			}
			want := providers.ErrFormat
			if truncate {
				if err := file.Truncate(runBuffer + 1); err != nil {
					t.Fatal(err)
				}
				want = io.ErrUnexpectedEOF
			} else if _, err := file.WriteAt([]byte{1}, runBuffer+1); err != nil {
				t.Fatal(err)
			}
			if err := store.add(t.Context(), packRow(p, 0, blockID, 0)); err != nil {
				t.Fatal(err)
			}
			got := make(capturedCovers)
			m := shardMerger{
				store: &store, limit: shardRows, opts: provenance.MergeOptions{TargetCountry: "UZ"},
				output: &shardOutput{emit: got.add},
			}
			if err := m.merge(t.Context()); !errors.Is(err, want) || len(got) > 0 {
				t.Fatalf("damaged run returned %v, %v", got, err)
			}
		})
	}
}

func TestInvalidOutOfScopeRowsStopPublication(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"geo.csv":      "network,country_code,asn\n192.0.2.0/24,UZ,64496\n203.0.113.0/24,DE,ASbad\n",
		"catalog.csv":  "asn,country,provider_type\n64496,UZ,isp\n64497,OT,isp\n",
		"catalog.json": `[{"asn":64496,"country":"UZ"},{"asn":"invalid","country":"DE"}]`,
		"vrps.json": `{"roas":[{"prefix":"192.0.2.0/24","asn":64496},` +
			`{"prefix":"203.0.113.0/24","asn":64497,"maxLength":23}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			f := Flags{Country: "UZ", Source: SourceMulti, Target: TargetFile, TargetMode: TargetModeRender}
			f.TargetOutput = filepath.Join(dir, "routes")
			f.Multi.Sources = providerIPInfo
			f.Multi.IPInfoURL = filepath.Join(dir, "geo.csv")
			f.Multi.SourcesCacheDir = filepath.Join(dir, "cache")
			f.ApplyDefaults()
			path := filepath.Join(dir, name)
			switch name {
			case "catalog.csv", "catalog.json":
				f.Multi.ASNCatalogSource = path
			case "vrps.json":
				f.Multi.RPKIVRPSource = path
			}
			const valid = "network,country_code,asn\n192.0.2.0/24,UZ,64496\n"
			if err := os.WriteFile(f.Multi.IPInfoURL, []byte(valid), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := Run(t.Context(), f, "test", discardLogger(), nil); err == nil {
				t.Fatal("accepted invalid row")
			}
			if _, err := os.Stat(f.TargetOutput); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("published invalid snapshot: %v", err)
			}
		})
	}
}

func TestShardMappedBoundary(t *testing.T) {
	t.Parallel()
	addr := func(n uint64) netip.Addr {
		var raw [16]byte
		binary.BigEndian.PutUint64(raw[8:], n)

		return netip.AddrFrom16(raw)
	}
	obs := make([]provenance.Observation, shardRows+1)
	for i := range obs {
		obs[i] = provenance.Observation{
			Prefix: netip.PrefixFrom(addr(uint64(i)), 128), Source: provenance.SourceRIR,
			Country: "UZ", Policy: provenance.Policy201,
		}
	}
	obs[0].Prefix = netip.PrefixFrom(addr(0), 79)
	obs[shardRows].Prefix = netip.PrefixFrom(addr(1<<48), 128)
	end := obs[shardRows].Prefix.Addr().Prev()
	if !end.Is4In6() || provenance.RangeToCIDRs(addr(0), end) != nil {
		t.Fatal("external mapped endpoint accepted")
	}
	opts := provenance.MergeOptions{TargetCountry: "UZ"}
	want, err := provenance.Merge(obs, opts)
	if err != nil || !slices.Equal(want.IPv6, []netip.Prefix{obs[0].Prefix}) {
		t.Fatalf("reference cover %v: %v", want.IPv6, err)
	}
	var store shardStore
	for _, o := range obs {
		if err = store.observe(t.Context(), o); err != nil {
			t.Fatal(err)
		}
	}
	got := make(capturedCovers)
	m := shardMerger{store: &store, limit: shardRows, opts: opts, output: &shardOutput{emit: got.add}}
	if err = m.merge(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertCovers(t, got, m.dropped, want)

	// A cut one address before the mapped region yields a temporary mapped /96.
	got = make(capturedCovers)
	out := shardOutput{emit: got.add}
	lo := addr(0)
	const beforeMapped = 1<<48 - 1<<32 - 1
	for _, next := range []netip.Addr{addr(beforeMapped), addr(1 << 48), {}} {
		if err = out.append(want, lo, next.Prev()); err != nil {
			t.Fatal(err)
		}
		lo = next
	}
	if err = out.flush(); err != nil {
		t.Fatal(err)
	}
	assertCovers(t, got, 0, want)
}

func TestShardCleanupPreservesReplacement(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"merge", "cancel", "directory"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			store := shardStore{base: t.TempDir(), rows: []shardRow{{}}}
			t.Cleanup(func() {
				if err := store.close(); err != nil {
					t.Error(err)
				}
			})
			if err := store.spill(ctx); err != nil {
				t.Fatal(err)
			}
			if mode == "directory" {
				dir := store.dir
				if err := os.Rename(dir, dir+".moved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := store.close(); !errors.Is(err, fsio.ErrArtifact) {
					t.Fatalf("replaced directory: %v", err)
				}
				for _, path := range []string{dir, dir + ".moved"} {
					if entries, err := os.ReadDir(path); err != nil || len(entries) != 0 {
						t.Fatalf("directory %s: %v, %v", path, entries, err)
					}
				}

				return
			}
			path := store.runs[0].file.Name()
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			const replacement = "replacement"
			if err := os.WriteFile(path, []byte(replacement), fsio.SecretFileMode); err != nil {
				t.Fatal(err)
			}
			if mode == "cancel" {
				cancel()
			}
			scanErr := store.scan(ctx, func(shardRow) error { return nil })
			closeErr := store.close()
			if mode == "cancel" {
				if !errors.Is(scanErr, context.Canceled) || !errors.Is(closeErr, fsio.ErrArtifact) {
					t.Fatalf("canceled merge: %v, cleanup: %v", scanErr, closeErr)
				}
			} else if !errors.Is(scanErr, fsio.ErrArtifact) {
				t.Fatalf("merged replaced run: %v", scanErr)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != replacement {
				t.Fatalf("replacement changed: %q, %v", got, err)
			}
		})
	}
}

func TestBufferedRunIntegrityAndCleanup(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"append", "truncate", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			dir := t.TempDir()
			c := newMultiCycle(Flags{Country: "UZ"}, &providers.Fetcher{CacheDir: dir}, discardLogger(), nil)
			row := packRow(netip.MustParsePrefix("192.0.2.0/24"), 0, blockID, 0)
			c.store.rows = []shardRow{row}
			if err := c.store.spill(t.Context()); err != nil {
				t.Fatal(err)
			}
			file := c.store.runs[0].file
			want := providers.ErrFormat
			switch mode {
			case "append":
				if _, err := file.Write([]byte{0}); err != nil {
					t.Fatal(err)
				}
			case "truncate":
				if err := file.Truncate(0); err != nil {
					t.Fatal(err)
				}
			case "cancel":
				cancel()
				want = context.Canceled
			}
			c.store.rows = append(c.store.rows, row)
			got := make(capturedCovers)
			c.output.emit = got.add
			if err := c.run(ctx, nil, "test"); !errors.Is(err, want) || len(got) != 0 {
				t.Fatalf("got %v, error %v", got, err)
			}
			if filepath.Dir(c.store.dir) != dir {
				t.Fatalf("spill outside cache: %s", c.store.dir)
			}
			if _, err := os.Stat(c.store.dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("spill cleanup: %v", err)
			}
		})
	}
}

func TestDryRunDoesNotSpill(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "cache")
	f := Flags{DryRun: true, Multi: MultiSourceFlags{SourcesCacheDir: dir}}
	c := newMultiCycle(f, &providers.Fetcher{}, discardLogger(), nil)
	c.store.rows = make([]shardRow, runRows)
	row := packRow(netip.MustParsePrefix("192.0.2.0/24"), 0, blockID, 0)
	if err := c.store.add(t.Context(), row); err != nil {
		t.Fatal(err)
	}
	if len(c.store.rows) != runRows+1 {
		t.Fatal("dry run lost a row")
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) || c.store.dir != "" || len(c.store.runs) != 0 {
		t.Fatalf("dry run created spill files: %q %v", c.store.dir, err)
	}
}

func TestCycleRejectsChangedInputs(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"rir", "geo.gz", "rib.gz", "asns.json", "block", "vrps.gz", "extras"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := writeCorpus(t, smokeScale())
			f := Flags{Country: "UZ", ExtrasV4File: filepath.Join(dir, "extras")}
			if err := os.WriteFile(f.ExtrasV4File, []byte("203.0.113.0/24\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			f.Multi.RIRSources = filepath.Join(dir, "rir")
			f.Multi.IPInfoURL = filepath.Join(dir, "geo.gz")
			f.Multi.MRTSources = filepath.Join(dir, "rib.gz")
			f.Multi.ASNCatalogSource = filepath.Join(dir, "asns.json")
			f.Multi.BlocklistSources = filepath.Join(dir, "block")
			f.Multi.RPKIVRPSource = filepath.Join(dir, "vrps.gz")
			c := newMultiCycle(f, &providers.Fetcher{}, discardLogger(), nil)
			got := make(capturedCovers)
			c.output.emit = got.add
			changed := false
			c.phase = func(phase string) {
				if phase != "dfz" {
					return
				}
				path := filepath.Join(dir, name)
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
				changed = true
			}
			err := c.run(t.Context(), []string{providerIPInfo, providerRIR, providerMRT}, "test")
			if !changed || !errors.Is(err, providers.ErrFormat) || len(got) != 0 {
				t.Fatalf("changed=%t published %v: %v", changed, got, err)
			}
		})
	}
}

func TestShardVRPCompaction(t *testing.T) {
	t.Parallel()
	root := netip.MustParsePrefix("2001:db8::/32")
	m := shardMerger{limit: 1, store: &shardStore{}, output: &shardOutput{emit: capturedCovers{}.add}}
	m.opts.TargetCountry = "UZ"
	for range shardRows {
		for _, asn := range []uint32{64496, 64497} {
			for _, bits := range []byte{32, 64} {
				if err := m.accept(packRow(root, asn, vrpID, bits)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if len(m.rows) != 0 || m.opts.VRPs.Len() != 2 {
		t.Fatal("VRPs retained as raw rows or duplicate origins")
	}
	child := netip.MustParsePrefix("2001:db8:1::/64")
	if err := m.accept(packRow(child, 0, blockID, 0)); err != nil {
		t.Fatal(err)
	}
	if m.opts.VRPs.Validate(child, 64496) != provenance.RPKIValid ||
		m.opts.VRPs.Validate(child, 64498) != provenance.RPKIInvalid {
		t.Fatal("lost covering origin or maximum length")
	}
	if err := m.indexVRP(packRow(root, 64497, vrpID, 32), 2); err != nil {
		t.Fatal(err)
	}
	if err := m.indexVRP(packRow(root, 64498, vrpID, 32), 2); !errors.Is(err, providers.ErrFormat) {
		t.Fatalf("accepted excessive active VRPs: %v", err)
	}
}

func TestSparseEnvelopeAndActiveLimit(t *testing.T) {
	t.Parallel()
	var sparse envelope
	addr := netip.MustParseAddr("2001:db8::")
	for range envelopeLimit + envelopeBatch {
		sparse.add(netip.PrefixFrom(addr, 128))
		addr = addr.Next().Next()
	}
	sparse.seal()
	if !sparse.full || len(sparse.cover) != 0 || !sparse.overlaps(netip.MustParsePrefix("2001:db8::/128")) {
		t.Fatal("sparse envelope failed to preserve all candidates")
	}
	m := shardMerger{limit: shardRows, rows: make([]shardRow, maxShardRows)}
	row := packRow(netip.MustParsePrefix("192.0.2.0/24"), 0, blockID, 0)
	if err := m.accept(row); !errors.Is(err, providers.ErrFormat) {
		t.Fatalf("accepted excessive active set: %v", err)
	}
}

func TestStreamASNSelection(t *testing.T) {
	t.Parallel()
	f := Flags{Country: "UZ", BGPToolsASNs: "64497"}
	f.Multi.RIRSources = writeConflictCSV(t, "ripencc|DE|asn|64498|1|20200101|allocated\n")
	f.Multi.IPInfoURL = writeConflictCSV(t, "network,country_code,asn\n192.0.2.0/24,UZ,64496\n203.0.113.0/24,DE,64499\n")
	f.Multi.ASNCatalogSource = writeConflictCSV(t, "asn,country,provider_type\n64497,DE,isp\n64500,DE,cdn\n")
	c := newMultiCycle(f, &providers.Fetcher{}, discardLogger(), nil)
	t.Cleanup(func() {
		if closeErr := errors.Join(c.passes.Close(), c.rpki.Close()); closeErr != nil {
			t.Error(closeErr)
		}
	})
	if err := c.collect(t.Context(), []string{providerIPInfo, providerRIR}, "test"); err != nil {
		t.Fatal(err)
	}
	if len(c.snap.ASNs) != 2 || c.snap.ASNs[64496].Country != "UZ" || c.snap.ASNs[64497].Provider != provenance.ProviderISP {
		t.Fatalf("unexpected ASN selection: %v", c.snap.ASNs)
	}
}

func TestDryWindowPreservesDuplicates(t *testing.T) {
	t.Parallel()
	a := packRow(netip.MustParsePrefix("192.0.2.0/24"), 0, blockID, 0)
	b := packRow(netip.MustParsePrefix("198.51.100.0/24"), 0, blockID, 0)
	c := packRow(netip.MustParsePrefix("203.0.113.0/24"), 0, blockID, 0)
	rows := []shardRow{c, b, b, b, b, a, a, b, c}
	s := shardStore{dryRun: true}
	got := make([]shardRow, 0, len(rows))
	for {
		for _, row := range rows {
			s.addDry(row, 2)
		}
		if err := s.scan(t.Context(), func(row shardRow) error {
			got = append(got, row)

			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if !s.nextWindow() {
			break
		}
	}
	slices.SortFunc(rows, compareRows)
	if !slices.Equal(got, rows) || s.dir != "" {
		t.Fatalf("dry-run order or multiplicity: %v", got)
	}
}

func TestSpillGuards(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		err   error
		store *shardStore
	}{
		{providers.ErrConfig, &shardStore{dryRun: true}},
		{providers.ErrFormat, &shardStore{runs: make(runQueue, maxRuns)}},
	} {
		if err := tc.store.spill(t.Context()); !errors.Is(err, tc.err) || tc.store.dir != "" {
			t.Fatalf("unexpected spill: %q, %v", tc.store.dir, err)
		}
	}
}

func TestLateTargetClassification(t *testing.T) {
	t.Parallel()
	const (
		header  = "network,country_code,asn,as_name\n"
		target  = "192.0.2.0/24,UZ,64496,\n"
		foreign = "203.0.113.0/24,DE,64496,Cloudflare\n"
	)
	for _, rows := range []string{foreign + target, target + foreign} {
		f := Flags{Country: "UZ"}
		f.Multi.PolicyByProvider = true
		f.Multi.IPInfoURL = writeConflictCSV(t, header+rows)
		c := newMultiCycle(f, &providers.Fetcher{}, discardLogger(), nil)
		got := make(capturedCovers)
		c.output.emit = got.add
		if err := c.run(t.Context(), []string{providerIPInfo}, "test"); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got[provenance.Policy203], []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}) {
			t.Fatalf("lost earlier classification: %v", got)
		}
	}
}

func TestShardFilteredBlockedCovers(t *testing.T) {
	t.Parallel()
	f := Flags{Target: TargetGoBGPFeed}
	if !needsPolicyCovers(&f) {
		t.Fatal("GoBGP lost policy groups without a breaker")
	}
	out := multiOutput{target: f.Target}
	out.covers.policies = make(policyCovers)
	shards := shardOutput{emit: out.stage, filter: map[provenance.Policy]bool{provenance.Policy202: true}}
	p := netip.MustParsePrefix
	result := provenance.MergeResult{
		ByPolicyV4: map[provenance.Policy][]netip.Prefix{provenance.Policy201: {p("192.0.2.128/25")}},
		ByPolicyV6: map[provenance.Policy][]netip.Prefix{provenance.Policy202: {p("2001:db8::80/121")}},
		BlockedV4:  []netip.Prefix{p("192.0.2.0/25")},
		BlockedV6:  []netip.Prefix{p("2001:db8::/121")},
	}
	for _, lo := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		if err := shards.append(result, lo, netip.Addr{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := shards.flush(); err != nil {
		t.Fatal(err)
	}
	got := out.covers
	if !slices.Equal(got.blockedV4, result.BlockedV4) || !slices.Equal(got.blockedV6, result.BlockedV6) ||
		len(got.v4) != 0 || !slices.Equal(got.v6, result.ByPolicyV6[provenance.Policy202]) ||
		len(got.policies) != 2 || !slices.Equal(got.policies[provenance.Policy201], result.ByPolicyV4[provenance.Policy201]) ||
		!slices.Equal(got.policies[provenance.Policy202], got.v6) {
		t.Fatalf("filtered covers: %+v", got)
	}
}

package app

import (
	"bufio"
	"compress/gzip"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/provenance"
	"github.com/ioplane/georoute/internal/providers"
)

const (
	scaleEnv   = "GEOROUTE_BENCH_SCALE"
	feedBase   = "https://github.com/ioplane/georoute/"
	corpusSeed = 0x15
)

type cycleScale struct {
	Name        string `json:"name"`
	GeoRecords  int    `json:"geo_records"`
	VRPBytes    int    `json:"vrp_bytes"`
	MRTPrefixes int    `json:"mrt_prefixes"`
}

func smokeScale() cycleScale {
	return cycleScale{Name: "ci", GeoRecords: 64, VRPBytes: 4096, MRTPrefixes: 16}
}

func profileScale() (cycleScale, error) {
	scale := smokeScale()
	switch name := os.Getenv(scaleEnv); name {
	case "", "ci":
	case "systemd256m":
		scale = cycleScale{Name: name, GeoRecords: 4_194_304, VRPBytes: 128 << 20, MRTPrefixes: 1_048_576}
	default:
		return cycleScale{}, fmt.Errorf("unknown %s: %q", scaleEnv, name)
	}

	for _, field := range []struct {
		dest *int
		key  string
		low  int
		high int
	}{
		{&scale.GeoRecords, "GEOROUTE_BENCH_GEO_RECORDS", 8, 8 << 20},
		{&scale.VRPBytes, "GEOROUTE_BENCH_VRP_BYTES", 256, 128 << 20},
		{&scale.MRTPrefixes, "GEOROUTE_BENCH_MRT_PREFIXES", 2, 4 << 20},
	} {
		if raw, ok := os.LookupEnv(field.key); ok {
			value, err := strconv.ParseUint(raw, 10, 31)
			if err != nil || int(value) < field.low || int(value) > field.high {
				return cycleScale{}, fmt.Errorf("%s must be in [%d,%d], got %q", field.key, field.low, field.high, raw)
			}
			*field.dest = int(value)
		}
	}

	return scale, nil
}

func TestCycleScaleBounds(t *testing.T) {
	t.Setenv(scaleEnv, "systemd256m")
	t.Setenv("GEOROUTE_BENCH_GEO_RECORDS", "8")
	t.Setenv("GEOROUTE_BENCH_VRP_BYTES", "256")
	t.Setenv("GEOROUTE_BENCH_MRT_PREFIXES", "2")
	scale, err := profileScale()
	want := cycleScale{Name: "systemd256m", GeoRecords: 8, VRPBytes: 256, MRTPrefixes: 2}
	if err != nil || scale != want {
		t.Fatalf("minimum scale: got %+v, %v", scale, err)
	}
	var payload strings.Builder
	if writeErr := writeVRPs(&payload, scale.VRPBytes); writeErr != nil || payload.Len() != scale.VRPBytes {
		t.Fatalf("VRP payload: %d bytes, %v", payload.Len(), writeErr)
	}
	table, parseErr := provenance.ParseVRPJSON(strings.NewReader(payload.String()))
	if parseErr != nil || table.Len() < 2 {
		t.Fatalf("minimum payload: %d VRPs, %v", table.Len(), parseErr)
	}

	for _, tc := range []struct{ key, value string }{
		{scaleEnv, "unknown"},
		{"GEOROUTE_BENCH_GEO_RECORDS", "7"},
		{"GEOROUTE_BENCH_VRP_BYTES", "134217729"},
		{"GEOROUTE_BENCH_MRT_PREFIXES", "-1"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			t.Setenv(scaleEnv, "ci")
			t.Setenv(tc.key, tc.value)
			if _, fieldErr := profileScale(); fieldErr == nil || !strings.Contains(fieldErr.Error(), tc.key) {
				t.Fatalf("expected rejection of %s, got %v", tc.key, fieldErr)
			}
		})
	}
}

func splitMix64(state *uint64) uint64 {
	*state += 0x9e3779b97f4a7c15
	z := *state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb

	return z ^ (z >> 31)
}

// Even rows use IPv4 /24s. Odd rows use IPv6 /56s with the same child layout.
func corpusPrefix(row, offset, depth int) netip.Prefix {
	index := row / 2
	if row%2 == 0 {
		var addr [4]byte
		binary.BigEndian.PutUint32(addr[:], 0xc0000200+uint32(index)<<8+uint32(offset))

		return netip.PrefixFrom(netip.AddrFrom4(addr), 24+depth)
	}
	addr := [16]byte{0x20, 1, 0x0d, 0xb8, byte(index >> 16), byte(index >> 8), byte(index), byte(offset)}

	return netip.PrefixFrom(netip.AddrFrom16(addr), 56+depth)
}

func writeGeo(w io.Writer, rows int) error {
	if _, err := io.WriteString(w, "network,country_code,asn\n"); err != nil {
		return err
	}
	state := uint64(corpusSeed)
	quarter := 0
	for i := range rows {
		if i > 0 && i%8 == 0 {
			quarter = int(splitMix64(&state)%4) * 64
		}
		// Target parent, foreign quarter, target restoration, invalid origin.
		cc, asn, offset, depth := "UZ", 64496, 0, 0
		switch (i / 2) % 4 {
		case 1:
			cc, offset, depth = "DE", quarter, 2
		case 2:
			offset, depth = quarter+32, 3
		case 3:
			asn, offset, depth = 64497, quarter, 4
		}
		p := corpusPrefix(2*(i/8)+i%2, offset, depth)
		if _, err := fmt.Fprintf(w, "%s,%s,%d\n", p, cc, asn); err != nil {
			return err
		}
	}

	return nil
}

func writeVRPs(w io.Writer, size int) error {
	n, err := io.WriteString(w, `{"roas":[`)
	if err != nil {
		return err
	}
	left := size - n - len("]}")
	sep := ""
	for i := 0; ; i++ {
		p := corpusPrefix(i, 0, 0)
		row := fmt.Sprintf(`%s{"asn":64496,"prefix":"%s","maxLength":%d}`, sep, p, p.Addr().BitLen())
		// Authorize the first non-target MRT origin in each family, even at minimum scale.
		if i < 2 {
			row += fmt.Sprintf(`,{"asn":64511,"prefix":"%s"}`, corpusPrefix(i, 0, 1))
		}
		if len(row) > left {
			_, err = io.WriteString(w, "]}"+strings.Repeat(" ", left))

			return err
		}
		if _, err = io.WriteString(w, row); err != nil {
			return err
		}
		left -= len(row)
		sep = ","
	}
}

func writeRIB(w io.Writer, count int) error {
	record := func(subtype uint16, body []byte) error {
		var header [12]byte
		binary.BigEndian.PutUint16(header[4:], 13)
		binary.BigEndian.PutUint16(header[6:], subtype)
		binary.BigEndian.PutUint32(header[8:], uint32(len(body)))
		if _, err := w.Write(header[:]); err != nil {
			return err
		}
		_, err := w.Write(body)

		return err
	}

	// One peer with a four-byte ASN, followed by unicast RIBs with AS_SEQUENCE.
	peer := []byte{192, 0, 2, 1, 0, 0, 0, 1, 2, 192, 0, 2, 2, 192, 0, 2, 2}
	if err := record(1, binary.BigEndian.AppendUint32(peer, 64511)); err != nil {
		return err
	}
	for i := range count {
		p := corpusPrefix(i, 0, 1)
		subtype, origin := uint16(2), uint32(64511)
		if p.Addr().Is6() {
			subtype = 4
		}
		if i%16 >= 14 {
			origin = 64496
		}
		var buf [48]byte
		body := binary.BigEndian.AppendUint32(buf[:0], uint32(i))
		body = append(body, byte(p.Bits()))
		body = append(body, p.Addr().AsSlice()[:(p.Bits()+7)/8]...)
		body = append(body, 0, 1, 0, 0, 0, 0, 0, 0, 0, 9, 0x40, 2, 6, 2, 1)
		if err := record(subtype, binary.BigEndian.AppendUint32(body, origin)); err != nil {
			return err
		}
	}

	return nil
}

// Keep fixture generation and full uncompressed payloads out of the measured heap.
func writeCorpus(tb testing.TB, scale cycleScale) string {
	tb.Helper()
	dir := tb.TempDir()
	for _, feed := range []struct {
		write func(io.Writer, int) error
		name  string
		size  int
	}{
		{writeGeo, "geo.gz", scale.GeoRecords},
		{writeVRPs, "vrps.gz", scale.VRPBytes},
		{writeRIB, "rib.gz", scale.MRTPrefixes},
	} {
		file, err := os.OpenFile(filepath.Join(dir, feed.name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			tb.Fatal(err)
		}
		zipper := gzip.NewWriter(file)
		buf := bufio.NewWriterSize(zipper, 64<<10)
		if err = errors.Join(feed.write(buf, feed.size), buf.Flush(), zipper.Close(), file.Close()); err != nil {
			tb.Fatal(err)
		}
	}
	for name, data := range map[string]string{
		"rir":       "ripencc|UZ|asn|64496|1|20200101|allocated\nripencc|UZ|ipv4|198.51.100.0|256|20200101|allocated\n",
		"asns.json": `[{"asn":64496,"country":"UZ","provider_type":"isp"}]`,
		"block":     "192.0.2.64/27\n2001:db8:0:40::/59\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			tb.Fatal(err)
		}
	}

	return dir
}

// Only replace the network. Fetcher still stages, syncs and reopens its own cache.
type corpusTransport struct {
	dir   string
	reads int
}

func (c *corpusTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	file, err := providers.OpenReadNoFollow(filepath.Join(c.dir, filepath.Base(req.URL.Path)))
	if err != nil {
		return nil, err
	}
	c.reads++

	return &http.Response{StatusCode: http.StatusOK, Body: file, ContentLength: -1, Request: req}, nil
}

func kernelFile(tb testing.TB, path string) string {
	tb.Helper()
	if runtime.GOOS != "linux" {
		return "" // fail-silent-ok: Linux counters are optional on other systems.
	}
	f, err := providers.OpenReadNoFollow(path)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return "" // fail-silent-ok: procfs and cgroup v2 may be unavailable.
	}
	if err != nil {
		tb.Fatal(err)
	}
	defer fsio.CloseQuietly(f)

	const limit = 64 << 10
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) == 0 || len(data) > limit {
		tb.Fatalf("read %s: %d bytes, error %v", path, len(data), err)
	}

	return string(data)
}

func memoryBytes(tb testing.TB, raw string, unit uint64) uint64 {
	tb.Helper()
	n, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
	if err != nil || n > ^uint64(0)/unit {
		tb.Fatalf("invalid memory counter %q", raw)
	}

	return n * unit
}

type memorySample map[string]uint64

func sampleMemory(tb testing.TB) memorySample {
	tb.Helper()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	sample := memorySample{
		"heap_alloc": stats.HeapAlloc, "heap_inuse": stats.HeapInuse, "heap_sys": stats.HeapSys,
		"total_alloc": stats.TotalAlloc, "mallocs": stats.Mallocs, "num_gc": uint64(stats.NumGC),
		"vm_hwm": 0, "vm_rss": 0, "memory.peak": 0, "memory.current": 0,
	}
	for _, name := range []string{"memory.peak", "memory.current"} {
		if raw := kernelFile(tb, "/sys/fs/cgroup/"+name); raw != "" {
			sample[name] = memoryBytes(tb, raw, 1)
		}
	}
	for line := range strings.SplitSeq(kernelFile(tb, fmt.Sprintf("/proc/%d/status", os.Getpid())), "\n") {
		label, value, found := strings.Cut(line, ":")
		if !found || (label != "VmHWM" && label != "VmRSS") {
			continue
		}
		raw, ok := strings.CutSuffix(value, " kB")
		if !ok {
			tb.Fatalf("unexpected RSS unit in %q", line)
		}
		key := "vm_rss"
		if label == "VmHWM" {
			key = "vm_hwm"
		}
		sample[key] = memoryBytes(tb, raw, 1024)
	}

	return sample
}

func processCPU(tb testing.TB) int64 {
	tb.Helper()
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		tb.Fatal(err)
	}

	return usage.Utime.Nano() + usage.Stime.Nano()
}

type phaseStart struct {
	wall time.Time
	cpu  int64
}

func startPhase(tb testing.TB) phaseStart {
	tb.Helper()
	cpu := processCPU(tb)

	return phaseStart{wall: time.Now(), cpu: cpu}
}

type phaseTime struct {
	WallNS int64 `json:"wall_ns"`
	CPUNS  int64 `json:"cpu_ns"`
}

func (s phaseStart) elapsed(tb testing.TB) phaseTime {
	tb.Helper()

	return phaseTime{WallNS: time.Since(s.wall).Nanoseconds(), CPUNS: processCPU(tb) - s.cpu}
}

type cycleProfile struct {
	Phases  map[string]phaseTime `json:"phases"`
	Peak    memorySample         `json:"peak"`
	AfterGC memorySample         `json:"after_gc"`
	Delta   memorySample         `json:"delta"`
	Cache   string               `json:"cache"`
	Digest  string               `json:"digest"`
	Scale   cycleScale           `json:"scale"`
	VRPs    int                  `json:"vrps"`
	IPv4    int                  `json:"ipv4"`
	IPv6    int                  `json:"ipv6"`
	Dropped int                  `json:"dropped"`
	Calls   int                  `json:"oracle_calls"`
	Ratio   float64              `json:"cpu_ratio"`
	DFZ     bool                 `json:"require_dfz_announced"`
}

func (p *cycleProfile) finish(tb testing.TB, name string, start phaseStart) {
	tb.Helper()
	p.Phases[name] = start.elapsed(tb)
	p.sample(tb, name)
}

func (p *cycleProfile) sample(tb testing.TB, boundary string) {
	tb.Helper()
	for key, value := range sampleMemory(tb) {
		p.Peak[key] = max(p.Peak[key], value)
	}
	if p.Scale.Name == "systemd256m" {
		tb.Logf("dfz=%t cache=%s boundary=%s peak=%v", p.DFZ, p.Cache, boundary, p.Peak)
	}
}

func (p *cycleProfile) run(tb testing.TB, fetcher *providers.Fetcher) {
	tb.Helper()
	f := Flags{Country: "UZ", CacheRefreshTTL: DefaultCacheMaxAge, Target: TargetFile}
	f.Multi.ASNCatalogSource = feedBase + "asns.json"
	f.Multi.RIRSources = feedBase + "rir"
	f.Multi.IPInfoURL = feedBase + "geo.gz"
	f.Multi.BlocklistSources = feedBase + "block"
	f.Multi.MRTSources = feedBase + "rib.gz"
	ctx := tb.Context()

	total := startPhase(tb)
	start := startPhase(tb)
	snap, _, blocks, err := collectAllSources(ctx, f, "bench", fetcher, []string{providerRIR, providerIPInfo}, discardLogger(), nil)
	if err != nil {
		tb.Fatal(err)
	}
	p.finish(tb, "ingest", start)
	if len(snap.Observations) != p.Scale.GeoRecords+1 || len(blocks) != 2 {
		tb.Fatalf("ingested %d observations, %d blocks", len(snap.Observations), len(blocks))
	}

	start = startPhase(tb)
	rib, _, err := ingestMRTProvider(ctx, f, fetcher, f.Country, snap)
	if err != nil {
		tb.Fatal(err)
	}
	snap.Merge(rib)
	p.finish(tb, "dfz", start)
	if len(snap.DFZRoutes) != p.Scale.MRTPrefixes {
		tb.Fatalf("unexpected DFZ count %d", len(snap.DFZRoutes))
	}

	start = startPhase(tb)
	vrps, err := providers.FetchVRPTable(ctx, fetcher, feedBase+"vrps.gz", 0)
	if err != nil {
		tb.Fatal(err)
	}
	p.finish(tb, "rpki", start)
	p.VRPs = vrps.Len()

	start = startPhase(tb)
	var oracleStart phaseStart
	var oracle phaseTime
	enrichObservationsFromASNCatalog(snap.Observations, snap.ASNs)
	result, err := provenance.Merge(snap.Observations, provenance.MergeOptions{
		TargetCountry: f.Country, VRPs: vrps, RejectRPKIInvalid: true, AssignPolicyByProvider: true,
		AdditionalExclusions: blocks, DFZAnnounced: snap.DFZRoutes, RequireDFZAnnounced: p.DFZ,
		TraceOracle: func(enter bool) {
			if enter {
				p.Calls++
				p.sample(tb, "oracle_entry")
				oracleStart = startPhase(tb)

				return
			}
			elapsed := oracleStart.elapsed(tb)
			oracle.WallNS += elapsed.WallNS
			oracle.CPUNS += elapsed.CPUNS
		},
	})
	if err != nil {
		tb.Fatal(err)
	}
	p.finish(tb, "merge", start)
	inclusive := p.Phases["merge"]
	p.Phases["oracle"] = oracle
	p.Phases["merge"] = phaseTime{WallNS: inclusive.WallNS - oracle.WallNS, CPUNS: inclusive.CPUNS - oracle.CPUNS}

	start = startPhase(tb)
	v4, v6, err := selectPolicyFilteredCovers(f, result)
	if err != nil {
		tb.Fatal(err)
	}
	output := cover.RenderLines(slices.Concat(v4, v6))
	p.Phases["render"] = start.elapsed(tb)
	p.Phases["total"] = total.elapsed(tb)
	p.sample(tb, "render")
	p.IPv4, p.IPv6, p.Dropped = len(v4), len(v6), result.RPKIDropped
	p.Digest = fsio.HashSHA256Hex(output)
	p.validate(tb, result, blocks)
}

func (p *cycleProfile) validate(tb testing.TB, result provenance.MergeResult, blocks []netip.Prefix) {
	tb.Helper()
	for _, name := range []string{"ingest", "dfz", "rpki", "merge", "oracle", "render", "total"} {
		phase, ok := p.Phases[name]
		if !ok || phase.CPUNS < 0 || phase.WallNS <= 0 {
			tb.Fatalf("invalid %s timing %+v", name, phase)
		}
	}
	if p.Calls != 2 || p.Dropped < 2 || p.VRPs < 2 {
		tb.Fatalf("oracle calls=%d, invalid origins=%d, VRPs=%d", p.Calls, p.Dropped, p.VRPs)
	}
	for i, prefixes := range [][]netip.Prefix{result.IPv4, result.IPv6} {
		if err := cover.VerifyMinimalCover(prefixes, blocks[i:i+1]); err != nil {
			tb.Fatal(err)
		}
		for offset, expected := range map[int]bool{0: false, 32: true, 64: false, 128: !p.DFZ} {
			addr := corpusPrefix(i, offset, 8).Addr()
			if slices.ContainsFunc(prefixes, func(prefix netip.Prefix) bool { return prefix.Contains(addr) }) != expected {
				tb.Fatalf("unexpected membership at %s, want %t", addr, expected)
			}
		}
	}
}

func profilePair(tb testing.TB, dir string, scale cycleScale, dfz, logResults bool) [2]cycleProfile {
	tb.Helper()
	source := &corpusTransport{dir: dir}
	fetcher := providers.NewFetcher(tb.TempDir(), "bench", DefaultRunTimeout, false, false)
	fetcher.Client.Transport = source
	var pair [2]cycleProfile
	runtime.GC()
	for i, cache := range []string{"cold", "warm"} {
		p := &pair[i]
		p.Cache, p.Scale, p.DFZ = cache, scale, dfz
		p.Phases = make(map[string]phaseTime)
		p.Peak = make(memorySample)
		before := sampleMemory(tb)
		p.run(tb, fetcher)
		runtime.GC()
		p.AfterGC = sampleMemory(tb)
		p.Delta = make(memorySample)
		for _, key := range []string{"total_alloc", "mallocs", "num_gc"} {
			p.Delta[key] = p.AfterGC[key] - before[key]
		}
		total := p.Phases["total"]
		p.Ratio = float64(total.CPUNS) / float64(total.WallNS)
		if source.reads != 6 || p.Digest != pair[0].Digest {
			tb.Fatalf("%s cache: %d cumulative downloads, digest %s, cold digest %s", cache, source.reads, p.Digest, pair[0].Digest)
		}
		if logResults {
			raw, err := json.Marshal(p)
			if err != nil {
				tb.Fatal(err)
			}
			tb.Logf("%s", raw)
		}
	}

	return pair
}

func TestMultiSourceCycleProfileSmoke(t *testing.T) {
	existing := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, existing)
	scale := smokeScale()
	dir := writeCorpus(t, scale)
	for _, dfz := range []bool{false, true} {
		profilePair(t, dir, scale, dfz, true)
	}
}

func TestSystemdBudgetProfile(t *testing.T) {
	if os.Getenv(scaleEnv) == "" {
		t.Skip("set GEOROUTE_BENCH_SCALE to run the resource profile")
	}
	scale, err := profileScale()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("preparing corpus %+v seed=%d", scale, corpusSeed)
	for _, name := range []string{"memory.max", "memory.high", "memory.swap.max", "cpu.max"} {
		t.Logf("%s=%q", name, strings.TrimSpace(kernelFile(t, "/sys/fs/cgroup/"+name)))
	}
	dir := writeCorpus(t, scale)
	for _, dfz := range []bool{false, true} {
		t.Run(fmt.Sprintf("dfz=%t", dfz), func(t *testing.T) {
			t.Logf("before ingest: %v", sampleMemory(t))
			profilePair(t, dir, scale, dfz, true)
		})
	}
}

func (p *cycleProfile) addMetrics(sums map[string]float64) {
	prefix := p.Cache + "_"
	for name, phase := range p.Phases {
		sums[prefix+name+"_ns/op"] += float64(phase.WallNS)
		sums[prefix+name+"_cpu_ns/op"] += float64(phase.CPUNS)
	}
	sums[prefix+"cpu_ratio"] += p.Ratio
	for label, sample := range map[string]memorySample{"peak": p.Peak, "after_gc": p.AfterGC, "delta": p.Delta} {
		for name, value := range sample {
			sums[prefix+label+"_"+name+"/op"] += float64(value)
		}
	}
}

func BenchmarkMultiSourceCycle(b *testing.B) {
	scale, err := profileScale()
	if err != nil {
		b.Fatal(err)
	}
	dir := writeCorpus(b, scale)
	for _, dfz := range []bool{false, true} {
		b.Run(fmt.Sprintf("dfz=%t", dfz), func(b *testing.B) {
			sums := make(map[string]float64)
			b.ReportAllocs()
			for b.Loop() {
				pair := profilePair(b, dir, scale, dfz, len(sums) == 0)
				for i := range pair {
					pair[i].addMetrics(sums)
				}
			}
			for unit, sum := range sums {
				b.ReportMetric(sum/float64(b.N), unit)
			}
		})
	}
}

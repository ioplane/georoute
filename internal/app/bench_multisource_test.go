package app

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/extras"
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

func systemdScale() cycleScale {
	return cycleScale{Name: "systemd256m", GeoRecords: 4_194_304, VRPBytes: 128 << 20, MRTPrefixes: 1_048_576}
}

func profileScale() (cycleScale, error) {
	scale := smokeScale()
	switch name := os.Getenv(scaleEnv); name {
	case "", "ci":
	case "systemd256m":
		scale = systemdScale()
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

// Only synthetic #15 benchmark coordinates extend beyond the documentation
// blocks. Keep the arithmetic sequence stable for comparison with the baseline.
func corpusPrefix(row, offset, depth int) netip.Prefix {
	index := row / 2
	if row%2 == 0 {
		var addr [4]byte
		base := netip.MustParseAddr("192.0.2.0").As4()
		binary.BigEndian.PutUint32(addr[:], binary.BigEndian.Uint32(base[:])+uint32(index)<<8+uint32(offset))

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

const profileBlocks = "192.0.2.64/27\n2001:db8:0:40::/59\n"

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
		if err = errors.Join(feed.write(buf, feed.size), buf.Flush(), zipper.Close(), file.Sync()); err != nil {
			tb.Fatal(err)
		}
		fsio.DropPages(file)
		if err = file.Close(); err != nil {
			tb.Fatal(err)
		}
	}
	for name, data := range map[string]string{
		"rir":       "ripencc|UZ|asn|64496|1|20200101|allocated\nripencc|UZ|ipv4|198.51.100.0|256|20200101|allocated\n",
		"asns.json": `[{"asn":64496,"country":"UZ","provider_type":"isp"}]`,
		"block":     profileBlocks,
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

type corpusBody struct {
	*os.File
}

func (b corpusBody) Close() error {
	fsio.DropPages(b.File)

	return b.File.Close()
}

func (c *corpusTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	file, err := providers.OpenReadNoFollow(filepath.Join(c.dir, filepath.Base(req.URL.Path)))
	if err != nil {
		return nil, err
	}
	c.reads++

	return &http.Response{StatusCode: http.StatusOK, Body: corpusBody{file}, ContentLength: -1, Request: req}, nil
}

func kernelFile(tb testing.TB, path string) string {
	tb.Helper()
	if runtime.GOOS != "linux" {
		return "" // fail-silent-ok: Linux counters are optional on other systems.
	}
	f, err := providers.OpenReadNoFollow(path)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		if os.Getenv(scaleEnv) == "systemd256m" &&
			(path == "/sys/fs/cgroup/memory.events" || path == "/sys/fs/cgroup/memory.peak") {
			tb.Fatalf("required counter %s: %v", path, err)
		}

		return "" // fail-silent-ok: optional counters may be unavailable.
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

func profileFlags(dfz bool) Flags {
	f := Flags{Country: "UZ", CacheRefreshTTL: DefaultCacheMaxAge, Target: TargetFile, TargetMode: TargetModeRender}
	f.Multi.ASNCatalogSource = feedBase + "asns.json"
	f.Multi.RIRSources = feedBase + "rir"
	f.Multi.IPInfoURL = feedBase + "geo.gz"
	f.Multi.BlocklistSources = feedBase + "block"
	f.Multi.MRTSources = feedBase + "rib.gz"
	f.Multi.RPKIVRPSource = feedBase + "vrps.gz"
	f.Multi.RequireDFZAnnounced = dfz
	f.Multi.PolicyByProvider = true

	return f
}

func (p *cycleProfile) run(tb testing.TB, fetcher *providers.Fetcher) {
	tb.Helper()
	cycle := newMultiCycle(profileFlags(p.DFZ), fetcher, discardLogger(), nil)
	blocks, err := extras.ParseCanonicalCIDRs([]byte(profileBlocks), "profile")
	if err != nil {
		tb.Fatal(err)
	}
	render := profileRenderer{digest: sha256.New(), profile: p, file: multiOutput{target: TargetFile}}
	render.open(tb, fetcher.CacheDir)
	defer func() {
		if render.file.file != nil {
			fsio.CloseQuietly(render.file.file)
		}
	}()
	cycle.output.emit = func(pol provenance.Policy, prefix netip.Prefix) error {
		if pol != "" {
			return nil
		}
		if len(render.batch) == shardRows ||
			(len(render.batch) > 0 && render.batch[0].Addr().Is4() != prefix.Addr().Is4()) {
			render.flush(tb, blocks)
		}
		render.batch = append(render.batch, prefix)

		return nil
	}
	var oracleStart phaseStart
	cycle.trace = func(enter bool) {
		if enter {
			p.Calls++
			if p.Calls == 1 {
				p.sample(tb, "oracle_entry")
			}
			oracleStart = startPhase(tb)

			return
		}
		p.accumulate("oracle", oracleStart.elapsed(tb))
	}
	total := startPhase(tb)
	start := startPhase(tb)
	cycle.phase = func(name string) {
		p.finish(tb, name, start)
		start = startPhase(tb)
	}
	if err = cycle.run(tb.Context(), []string{providerRIR, providerIPInfo, providerMRT}, "bench"); err != nil {
		tb.Fatal(err)
	}
	render.flush(tb, blocks)
	render.finish(tb)
	p.Phases["total"] = total.elapsed(tb)
	p.finish(tb, "merge", start)
	inclusive := p.Phases["merge"]
	for _, name := range []string{"oracle", "render"} {
		inclusive.WallNS -= p.Phases[name].WallNS
		inclusive.CPUNS -= p.Phases[name].CPUNS
	}
	p.Phases["merge"] = inclusive
	p.VRPs, p.Dropped = cycle.vrps, cycle.dropped
	p.Digest = hex.EncodeToString(render.digest.Sum(nil))
	if cycle.geo != p.Scale.GeoRecords+1 || cycle.blockCount != 2 || cycle.routes != p.Scale.MRTPrefixes {
		tb.Fatalf("ingested %d observations, %d blocks, %d routes", cycle.geo, cycle.blockCount, cycle.routes)
	}
	if render.file.count4 != p.IPv4 || render.file.count6 != p.IPv6 || len(render.file.sample) == 0 {
		tb.Fatal("file target disagrees with the verified cover")
	}
	p.validate(tb, render.members)
}

func (p *cycleProfile) accumulate(name string, elapsed phaseTime) {
	prev := p.Phases[name]
	p.Phases[name] = phaseTime{WallNS: prev.WallNS + elapsed.WallNS, CPUNS: prev.CPUNS + elapsed.CPUNS}
}

type profileRenderer struct {
	digest  hash.Hash
	profile *cycleProfile
	prev    netip.Prefix
	batch   []netip.Prefix
	file    multiOutput
	members [2][4]bool
}

func (r *profileRenderer) open(tb testing.TB, dir string) {
	tb.Helper()
	if err := fsio.CheckSpillDir(dir); err != nil {
		tb.Fatal(err)
	}
	file, err := os.CreateTemp(dir, "profile-*")
	if err != nil {
		tb.Fatal(err)
	}
	if err = fsio.RemoveTemp(os.Remove, file.Name()); err != nil {
		tb.Fatal(errors.Join(err, file.Close()))
	}
	r.file.startFile(file)
}

func (r *profileRenderer) finish(tb testing.TB) {
	tb.Helper()
	start := startPhase(tb)
	if err := r.file.flushFile(true); err != nil {
		tb.Fatal(err)
	}
	if err := r.file.file.Close(); err != nil {
		tb.Fatal(err)
	}
	r.file.file = nil
	r.profile.accumulate("render", start.elapsed(tb))
}

func (r *profileRenderer) flush(tb testing.TB, blocks []netip.Prefix) {
	tb.Helper()
	if len(r.batch) == 0 {
		return
	}
	start := startPhase(tb)
	family := 0
	if r.batch[0].Addr().Is6() {
		if r.prev.Addr().Is4() {
			if err := r.file.flushFile(false); err != nil {
				tb.Fatal(err)
			}
			if !bytes.Equal(r.file.digest.Sum(nil), r.digest.Sum(nil)) {
				tb.Fatal("staged IPv4 digest disagrees with the verified cover")
			}
		}
		family = 1
		r.profile.IPv6 += len(r.batch)
	} else {
		r.profile.IPv4 += len(r.batch)
	}
	if err := cover.VerifyMinimalCover(r.batch, blocks); err != nil {
		tb.Fatal(err)
	}
	if err := cover.RejectZeroLength(r.batch, "profile"); err != nil {
		tb.Fatal(err)
	}
	if r.prev.IsValid() {
		if err := cover.VerifyMinimalCover([]netip.Prefix{r.prev, r.batch[0]}, blocks); err != nil {
			tb.Fatal(err)
		}
	}
	for j, offset := range [...]int{0, 32, 64, 128} {
		addr := corpusPrefix(family, offset, 8).Addr()
		r.members[family][j] = r.members[family][j] || cover.ContainsAddrSorted(r.batch, addr)
	}
	var buf [64]byte
	for _, prefix := range r.batch {
		if err := r.file.stage("", prefix); err != nil {
			tb.Fatal(err)
		}
		line := buf[:0]
		if r.prev.IsValid() {
			line = append(line, '\n')
		}
		if _, err := r.digest.Write(prefix.AppendTo(line)); err != nil {
			tb.Fatal(err)
		}
		r.prev = prefix
	}
	r.batch = r.batch[:0]
	r.profile.accumulate("render", start.elapsed(tb))
}

func (p *cycleProfile) validate(tb testing.TB, members [2][4]bool) {
	tb.Helper()
	for _, name := range []string{"ingest", "dfz", "replay", "rpki", "merge", "oracle", "render", "total"} {
		phase, ok := p.Phases[name]
		if !ok || phase.CPUNS < 0 || phase.WallNS <= 0 {
			tb.Fatalf("invalid %s timing %+v", name, phase)
		}
	}
	// Rows 6 and 7 of each group are invalid if the parent has a VRP.
	// Two additional VRPs authorize the first two non-target MRT origins.
	geo := p.Scale.GeoRecords
	wantDrops := min(geo/8*2+max(0, geo%8-6), p.VRPs-2)
	if p.Dropped != wantDrops {
		tb.Fatalf("RPKIDropped=%d, want %d", p.Dropped, wantDrops)
	}
	if p.Calls < 2 || p.VRPs < 2 || p.IPv4 == 0 || p.IPv6 == 0 {
		tb.Fatalf("oracle calls=%d, invalid origins=%d, VRPs=%d, IPv4=%d, IPv6=%d",
			p.Calls, p.Dropped, p.VRPs, p.IPv4, p.IPv6)
	}
	if p.Scale == systemdScale() {
		want := "ae44f3f9ca8abf6ea3651759856abff2e69a7b0975ca23e6094d68feab3f6769"
		if p.DFZ {
			want = "f930ac1ed4de5773fd603e3512f396771d6708a4aaa4aed8d7828b89c9ab10ea"
		}
		if p.Digest != want || p.Dropped != 1_048_576 || p.VRPs != 2_235_881 {
			tb.Fatalf("full corpus: digest %s, dropped %d, VRPs %d", p.Digest, p.Dropped, p.VRPs)
		}
	}
	for i, got := range members {
		want := [4]bool{false, true, false, !p.DFZ}
		if got != want {
			tb.Fatalf("unexpected membership for family %d: got %v want %v", i, got, want)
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

func checkMemoryEvents(raw string) error {
	seen := make(map[string]bool)
	for line := range strings.SplitSeq(strings.TrimSpace(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || seen[fields[0]] {
			return fmt.Errorf("invalid memory.events line %q", line)
		}
		key := fields[0]
		seen[key] = true
		if (key == "oom" || key == "oom_kill") && fields[1] != "0" {
			return fmt.Errorf("nonzero memory.events: %s", line)
		}
	}
	if !seen["oom"] || !seen["oom_kill"] {
		return errors.New("missing OOM counters in memory.events")
	}

	return nil
}

func TestMemoryEvents(t *testing.T) {
	t.Parallel()
	if err := checkMemoryEvents("high 12\noom 0\noom_kill 0\n"); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"", "   ", "oom 0", "oom 1\noom_kill 0", "oom 0\noom_kill 1", "oom 0\noom_kill bad"} {
		if err := checkMemoryEvents(raw); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
}

func checkBudgetLimits(t *testing.T) {
	t.Helper()
	for name, want := range map[string]string{
		"memory.max": "268435456", "memory.high": "134217728", "memory.swap.max": "0",
	} {
		got := strings.TrimSpace(kernelFile(t, "/sys/fs/cgroup/"+name))
		if got != want {
			t.Fatalf("%s=%q, want %s", name, got, want)
		}
	}
	cpu := strings.Fields(kernelFile(t, "/sys/fs/cgroup/cpu.max"))
	if len(cpu) != 2 {
		t.Fatalf("invalid cpu.max %q", cpu)
	}
	quota, period := memoryBytes(t, cpu[0], 1), memoryBytes(t, cpu[1], 1)
	if quota == 0 || period%2 != 0 || period/2 != quota {
		t.Fatalf("cpu.max=%q, want 0.5 CPU", cpu)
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
	if scale.Name == "systemd256m" && runtime.GOOS == "linux" {
		checkBudgetLimits(t)
	}
	dir := writeCorpus(t, scale)
	for _, dfz := range []bool{false, true} {
		t.Run(fmt.Sprintf("dfz=%t", dfz), func(t *testing.T) {
			t.Logf("before ingest: %v", sampleMemory(t))
			pair := profilePair(t, dir, scale, dfz, true)
			if scale.Name == "systemd256m" && runtime.GOOS == "linux" {
				if eventsErr := checkMemoryEvents(kernelFile(t, "/sys/fs/cgroup/memory.events")); eventsErr != nil {
					t.Fatal(eventsErr)
				}
				for i := range pair {
					p := &pair[i]
					for _, key := range []string{"memory.peak", "vm_hwm", "vm_rss"} {
						if value := max(p.Peak[key], p.AfterGC[key]); value == 0 || value > 128<<20 {
							t.Errorf("%s %s=%d, require a positive sample <= 128 MiB", p.Cache, key, value)
						}
					}
					if elapsed := time.Duration(p.Phases["total"].WallNS); elapsed > 5*time.Minute {
						t.Errorf("%s cycle took %s, limit 5m", p.Cache, elapsed)
					}
				}
			}
		})
	}
}

type fileProfile struct {
	digest string
	lines  int64
}

// Observe the render summary without formatting or storing the log stream.
type renderHandler struct {
	slog.Handler

	observe func(slog.Attr) bool
}

func renderLogger(observe func(slog.Attr) bool) *slog.Logger {
	return slog.New(&renderHandler{Handler: slog.DiscardHandler, observe: observe})
}

func (*renderHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level == slog.LevelInfo
}

func (h *renderHandler) WithAttrs([]slog.Attr) slog.Handler {
	return h
}

func (h *renderHandler) Handle(_ context.Context, record slog.Record) error {
	if record.Message == "target render summary" {
		record.Attrs(h.observe)
	}

	return nil
}

func (p *fileProfile) logger() *slog.Logger {
	return renderLogger(func(attr slog.Attr) bool {
		switch attr.Key {
		case "candidate_hash":
			p.digest = attr.Value.String()
		case "input_count":
			p.lines = attr.Value.Int64()
		}

		return true
	})
}

func (p *fileProfile) checkPublished(t *testing.T, path string) string {
	t.Helper()
	file, err := providers.OpenReadNoFollow(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fsio.CloseQuietly(file)
	fsio.DisableReadAhead(file)
	reader := bufio.NewReaderSize(&baselineReader{file: file}, runBuffer)
	digest := sha256.New()
	var lines int64
	for {
		line, readErr := reader.ReadSlice('\n')
		if errors.Is(readErr, io.EOF) && len(line) == 0 {
			break
		}
		if readErr != nil || len(line) <= 1 {
			t.Fatalf("invalid published line %d: %v", lines+1, readErr)
		}
		if lines > 0 {
			if _, err = digest.Write([]byte{'\n'}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err = digest.Write(line[:len(line)-1]); err != nil {
			t.Fatal(err)
		}
		lines++
	}
	// The render summary excludes only the final LF. Compare the entire file across cycles.
	if got := hex.EncodeToString(digest.Sum(nil)); got != p.digest || lines == 0 || lines != p.lines {
		t.Fatalf("published %d lines, digest %s, want %d lines, digest %s", lines, got, p.lines, p.digest)
	}
	if _, err = digest.Write([]byte{'\n'}); err != nil {
		t.Fatal(err)
	}

	return hex.EncodeToString(digest.Sum(nil))
}

// Exercise the actual file commit and the persisted policy baselines in a separate profile.
func TestSystemdBudgetProfileWithBreaker(t *testing.T) {
	scale, err := profileScale()
	if err != nil {
		t.Fatal(err)
	}
	enforce := scale.Name == "systemd256m" && runtime.GOOS == "linux"
	if enforce {
		checkBudgetLimits(t)
	}
	dir := writeCorpus(t, scale)
	for _, dfz := range []bool{false, true} {
		t.Run(fmt.Sprintf("dfz=%t", dfz), func(t *testing.T) {
			source := &corpusTransport{dir: dir}
			fetcher := providers.NewFetcher(t.TempDir(), "bench", DefaultRunTimeout, false, false)
			fetcher.Client.Transport = source
			defer fetcher.Client.CloseIdleConnections()
			f := profileFlags(dfz)
			f.Multi.SourcesCacheDir = fetcher.CacheDir
			f.Breaker = breakerFlags(t, TargetFile).Breaker
			f.TargetOutput = filepath.Join(t.TempDir(), "routes")
			var cold fileProfile
			for _, mode := range []string{"seed", "fail"} {
				f.Breaker.ColdStart = mode
				var rendered fileProfile
				cycle := newMultiCycle(f, fetcher, rendered.logger(), nil)
				start := time.Now()
				if runErr := cycle.runFile(t.Context(), []string{providerRIR, providerIPInfo, providerMRT}, "bench"); runErr != nil {
					t.Fatal(runErr)
				}
				elapsed := time.Since(start)
				sample := sampleMemory(t)
				got := fileProfile{digest: rendered.checkPublished(t, f.TargetOutput), lines: rendered.lines}
				if mode == "seed" {
					cold = got
				} else if got != cold {
					t.Fatalf("warm file %+v, cold file %+v", got, cold)
				}
				if scale == systemdScale() {
					want := int64(1_507_046)
					if dfz {
						want = 65_538
					}
					if got.lines != want {
						t.Fatalf("published %d IPv4 prefixes, want %d", got.lines, want)
					}
				}
				t.Logf("breaker=%s elapsed=%s memory=%v lines=%d sha256=%s", mode, elapsed, sample, got.lines, got.digest)
				if source.reads != 6 {
					t.Fatalf("unexpected downloads: %d", source.reads)
				}
				if enforce {
					if eventsErr := checkMemoryEvents(kernelFile(t, "/sys/fs/cgroup/memory.events")); eventsErr != nil {
						t.Fatal(eventsErr)
					}
					for _, name := range []string{"memory.peak", "vm_hwm", "vm_rss"} {
						if sample[name] == 0 || sample[name] > 128<<20 {
							t.Errorf("%s %s=%d, require a positive sample <= 128 MiB", mode, name, sample[name])
						}
					}
					if elapsed > 5*time.Minute {
						t.Errorf("%s cycle took %s, limit 5m", mode, elapsed)
					}
				}
			}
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

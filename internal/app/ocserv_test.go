package app

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/ocserv"
	"github.com/ioplane/georoute/internal/provenance"
)

func ocservArgs(t *testing.T) []string {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, minimalRipeBody) // fail-silent-ok: client checks response
	}))
	t.Cleanup(srv.Close)
	d := t.TempDir()
	writeBreakerFixture(t, filepath.Join(d, "exclude"), "192.0.2.128/25\n")
	return []string{
		"--target=ocserv", "--mode=render", "--country=UZ", "--feed-url=" + srv.URL,
		"--cache-file=" + filepath.Join(d, "cache"), "--last-success-file=" + filepath.Join(d, "last"),
		"--lock-file=" + filepath.Join(d, "lock"), "--ocserv-group=uz-split",
		"--ocserv-exclude-file=" + filepath.Join(d, "exclude"), "--ocserv-max-routes=3",
	}
}

func TestOcservCLI(t *testing.T) {
	f := signedPairFlags(t)
	args := append(ocservArgs(t), "--target-output="+f.TargetOutput, "--manifest-out="+f.ManifestOut, "--manifest-key-file="+f.KeyFile)
	if code := RunCLI(t.Context(), args, "test"); code != 0 {
		t.Fatalf("publish: %d", code)
	}
	data, sig := pairBytes(t, f.TargetOutput), pairBytes(t, f.ManifestOut)
	if !bytes.HasPrefix(data, []byte(ocservFeed+"\n")) {
		t.Fatalf("profile: %s", data)
	}
	verifyPairCLI(t, f, 0, "--target=ocserv")
	verifyPairCLI(t, f, 0, "--target=ocserv", "--country=uz", "--ocserv-group=uz-split")
	verifyPairCLI(t, f, 1, "--target=ocserv", "--country=RU")
	verifyPairCLI(t, f, 1, "--target=ocserv", "--ocserv-group=other")
	verifyPairCLI(t, f, 2, "--target=ocserv", "--ocserv-group=../")
	verifyPairCLI(t, f, 2, "--target=ocserv", "--country=")
	verifyPairCLI(t, f, 2, "--target=ocserv", "--mode=apply")
	verifyPairCLI(t, f, 2, "--target=ocserv", "--country=USA")
	verifyPairCLI(t, f, 2, "--target=ocserv", "--ocserv-family=all")
	verifyPairCLI(t, f, 1, "--target=gobgp-feed")
	if code := RunCLI(t.Context(), append(args, "--ocserv-max-routes=1"), "test"); code != 1 {
		t.Fatalf("budget: %d", code)
	}
	if !bytes.Equal(data, pairBytes(t, f.TargetOutput)) || !bytes.Equal(sig, pairBytes(t, f.ManifestOut)) {
		t.Fatal("replaced pair")
	}
	t.Setenv("GEOROUTE_COUNTRY", "RU")
	t.Setenv("GEOROUTE_OCSERV_GROUP", "other")
	verifyPairCLI(t, f, 1, "--target=ocserv")
	verifyPairCLI(t, f, 0, "--target=ocserv", "--country=UZ", "--ocserv-group=uz-split")
	if err := f.WriteSignedOutput(t.Context(), firstFeed); err != nil {
		t.Fatal(err)
	}
	verifyPairCLI(t, f, 1, "--target=ocserv")
}

func TestOcservStdout(t *testing.T) {
	out := captureStdout(t)
	args := ocservArgs(t)
	for _, arg := range args[len(args)-3:] {
		name, value, _ := strings.Cut(strings.TrimPrefix(arg, "--"), "=")
		t.Setenv(FlagEnvName(name), value)
	}
	t.Setenv("GEOROUTE_OCSERV_FAMILY", "ipv4")
	t.Setenv("GEOROUTE_OCSERV_MGMT_CIDRS", "203.0.113.10/32")
	t.Setenv("GEOROUTE_OCSERV_MAX_NO_ROUTES", "13")
	if code := RunCLI(t.Context(), append(args[:len(args)-3], "--target-output=-"), "test"); code != 0 {
		t.Fatalf("stdout: %d", code)
	}
	p, err := ocserv.ParseProfile(pairBytes(t, out.Name()))
	special, _ := provenance.SpecialUsePrefixes(false, false)
	if err != nil || len(p.Routes) != 2 || len(p.NoRoutes) != 13 || !slices.Equal(p.NoRoutes[11:], special[9:]) {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestOcservStartup(t *testing.T) {
	args := ocservArgs(t)
	for _, extra := range []string{
		"--mode=apply", "--target=file", "--ocserv-family=", "--ocserv-family=bad", "--ocserv-group=",
		"--ocserv-group=../", "--ocserv-exclude-file=", "--ocserv-max-routes=", "--ocserv-max-no-routes=",
		"--ocserv-max-no-routes=+1", "--ocserv-max-routes=-1", "--ocserv-max-routes=0", "--ocserv-max-routes=0x2",
		"--ocserv-max-routes=1.0", "--ocserv-max-no-routes=0", "--gobgp-family=all", "--gobgp-format=json",
		"--gobgp-exclude-file=", "--gobgp-policy-filter=201", "--gobgp-schema-version=1",
		"--iosxe-prefix-list=UZ", "--iosxe-ssh-port=22", "--iosxe-bgp-as=64496",
		"--frr-conf=/etc/frr/frr.conf", "--vtysh-binary=vtysh", "--nft-binary=nft", "--nft=true",
		"--reload=true", "--force=false", "--route-map=UZ", "--marker-prefix=UZ",
	} {
		if code := RunCLI(t.Context(), append(args, extra), "test"); code != 2 {
			t.Errorf("%s: %d", extra, code)
		}
	}
	for i := len(args) - 3; i < len(args); i++ {
		if code := RunCLI(t.Context(), slices.Delete(slices.Clone(args), i, i+1), "test"); code != 2 {
			t.Errorf("missing %s: %d", args[i], code)
		}
	}
	for _, input := range []string{"--ocserv-mgmt-cidrs=", "--ocserv-exclude-file="} {
		for _, out := range []string{"out", "manifest"} {
			d := t.TempDir()
			params := slices.Concat(args, []string{
				"--target-output=" + filepath.Join(d, "out"),
				"--manifest-out=" + filepath.Join(d, "manifest"),
				input + filepath.Join(d, out),
			})
			if code := RunCLI(t.Context(), params, "test"); code != 2 {
				t.Errorf("%s %s: %d", input, out, code)
			}
		}
	}
}

func ocservFlags(t *testing.T) Flags {
	t.Helper()
	f := breakerFlags(t, TargetOcserv)
	f.OcservGroup = "test"
	f.OcservMaxRoutes = "10"
	f.OcservExcludeFile = filepath.Join(t.TempDir(), "exclude")
	writeBreakerFixture(t, f.OcservExcludeFile, "203.0.113.0/24\n")
	return f
}

func TestOcservBreaker(t *testing.T) {
	f := ocservFlags(t)
	pair := signedPairFlags(t)
	f.ManifestOut, f.KeyFile = pair.ManifestOut, pair.KeyFile
	f.OcservMgmtCIDRs = "192.0.2.128/25"
	c := targetCovers{v4: []netip.Prefix{netip.MustParsePrefix(testPrefix1)}, v6: []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}}
	ops := targetOps{pair: defaultPairOps(), syncParent: fsio.SyncParent}
	ops.pair.syncFile = func(*os.File) error { return io.ErrClosedPipe }
	if err := ops.run(t.Context(), f, discardLogger(), nil, c); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	if _, err := os.Stat(breakerPath(t, f, "ipv4", "aggregate")); !os.IsNotExist(err) {
		t.Fatal("baseline persisted before publication")
	}
	for _, family := range []string{"all", "ipv6", "ipv4"} {
		f.OcservFamily = family
		if err := runTarget(t.Context(), f, discardLogger(), nil, c); err != nil {
			t.Fatal(err)
		}
		checkBaseline(t, f, "ipv4", "aggregate", "192.0.2.0/25")
		checkBaseline(t, f, "ipv6", "aggregate", "2001:db8::/32")
	}
	before := pairBytes(t, f.TargetOutput)
	f.OcservMgmtCIDRs = "192.0.2.0/25"
	if err := runTarget(t.Context(), f, discardLogger(), nil, c); !errors.Is(err, errBreakerBlocked) {
		t.Fatalf("drop: %v", err)
	}
	if !bytes.Equal(before, pairBytes(t, f.TargetOutput)) {
		t.Fatal("published blocked profile")
	}
}

func TestOcservBlocked(t *testing.T) {
	f := ocservFlags(t)
	f.Breaker.Enabled = false
	f.Country = "UZ"
	f.Source = SourceMulti
	d := t.TempDir()
	f.Multi.Sources = "rir"
	f.Multi.SourcesCacheDir = filepath.Join(d, "cache")
	f.Multi.RIRSources = filepath.Join(d, "rir")
	f.Multi.BlocklistSources = filepath.Join(d, "block")
	writeBreakerFixture(t, f.Multi.RIRSources, "ripencc|UZ|ipv4|192.0.2.0|256|20200101|allocated\nripencc|UZ|ipv6|2001:db8::|32|20200101|allocated\n")
	writeBreakerFixture(t, f.Multi.BlocklistSources, "192.0.2.128/25\n2001:db8:8000::/33\n")
	if err := Run(t.Context(), f, "test", discardLogger(), nil); err != nil {
		t.Fatal(err)
	}
	multi := pairBytes(t, f.TargetOutput)
	f.Source = SourceIPIntel
	f.Multi = MultiSourceFlags{}
	records := []provenance.Observation{
		{Prefix: netip.MustParsePrefix(testPrefix1), Policy: provenance.Policy201},
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), Policy: provenance.Policy201},
	}
	blocks := []netip.Prefix{netip.MustParsePrefix("192.0.2.128/25"), netip.MustParsePrefix("2001:db8:8000::/33")}
	snap, err := splitIPIntelRecords(records, blocks, nil, &f)
	if err != nil {
		t.Fatal(err)
	}
	if err = runSingleSource(t.Context(), f, discardLogger(), nil, snap); err != nil {
		t.Fatal(err)
	}
	p, err := ocserv.ParseProfile(multi)
	if err != nil || !bytes.Equal(multi, pairBytes(t, f.TargetOutput)) ||
		cover.RenderLines(p.Routes) != "192.0.2.0/25\n2001:db8::/33" || len(p.NoRoutes) != 19 {
		t.Fatalf("%s %v", multi, err)
	}
	c := targetCovers{v4: snap.v4, v6: snap.v6, blockedV4: snap.blockedV4, blockedV6: snap.blockedV6}
	got, err := renderOcserv(&f, &c)
	if err != nil || got != string(multi) {
		t.Fatalf("blocked target: %s %v", got, err)
	}
}

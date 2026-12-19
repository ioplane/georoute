package main

import (
	"flag"
	"log/slog"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestDiff(t *testing.T) {
	const (
		zeroRatio = "0/1"
		allIPv6   = "::/0"
		allIPv4   = "0.0.0.0/0"
	)
	for _, tc := range []struct{ prev, next, added, removed, unchanged, ratio string }{
		{"", "", "", "", "0", zeroRatio},
		{"", allIPv6, allIPv6, "", "0", zeroRatio},
		{allIPv4, "", "", allIPv4, "0", "1/1"},
		{allIPv6, "::/1 8000::/1 ::1/128", "", "", "340282366920938463463374607431768211456", zeroRatio},
		{"10.0.0.0/24 10.0.0.0/25", "10.0.0.128/25 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "10.0.0.0/25", "128", "1/2"},
		{"::/127 255.255.255.255/32", "::1/128 ::2/128", "::2/128", "255.255.255.255/32 ::/128", "1", "2/3"},
	} {
		d, err := Diff(feedPrefixes(t, tc.prev), feedPrefixes(t, tc.next))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(d.Added, feedPrefixes(t, tc.added)) || !slices.Equal(d.Removed, feedPrefixes(t, tc.removed)) || d.UnchangedCount.String() != tc.unchanged || d.DropRatio.String() != tc.ratio ||
			new(big.Int).Add(d.UnchangedCount, d.AddedAddrCount).Cmp(d.NextAddrCount) != 0 ||
			new(big.Int).Add(d.UnchangedCount, d.RemovedAddrCount).Cmp(d.PrevAddrCount) != 0 {
			t.Errorf("%+v: %+v", tc, d)
		}
	}
	_, err := Diff(nil, []netip.Prefix{{}})
	if err == nil {
		t.Fatal("invalid prefix accepted")
	}
}

func TestDiffMembership(t *testing.T) {
	for a := range 16 {
		for b := range 16 {
			var prev, next []netip.Prefix
			for i := range byte(4) {
				p := netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, i}), 32)
				if a&(1<<i) != 0 {
					prev = append(prev, p)
				}
				if b&(1<<i) != 0 {
					next = append(next, p)
				}
			}
			d, err := Diff(prev, next)
			if err != nil {
				t.Fatal(err)
			}
			for i := range byte(4) {
				contains := func(p netip.Prefix) bool { return p.Contains(netip.AddrFrom4([4]byte{192, 0, 2, i})) }
				if slices.ContainsFunc(d.Added, contains) != (b&^a&(1<<i) != 0) || slices.ContainsFunc(d.Removed, contains) != (a&^b&(1<<i) != 0) {
					t.Fatalf("%d -> %d: %+v", a, b, d)
				}
			}
		}
	}
}

func TestDiffCLI(t *testing.T) {
	dir := t.TempDir()
	prev, next := filepath.Join(dir, "prev"), filepath.Join(dir, "next")
	for path, s := range map[string]string{prev: "192.0.2.0/31", next: "192.0.2.1/32"} {
		err := os.WriteFile(path, []byte(s), 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}
	for limit, want := range map[string]int{"1/2": 0, "1/3": 1, "9007199254740991/18014398509481984": 1, "1/0": 1, "0.5": 1, "": 1} {
		var f cliFlags
		fs := flag.NewFlagSet("diff", flag.ContinueOnError)
		registerFeedFlags(fs, &f)
		err := fs.Parse([]string{"--diff-prev", prev, "--diff-next", next, "--max-drop-ratio", limit})
		if err != nil {
			t.Fatal(err)
		}
		if handled, code := f.artifacts(fs); !handled || code != want {
			t.Errorf("limit %q: %d", limit, code)
		}
	}
	var f cliFlags
	fs := flag.NewFlagSet("diff-positional", flag.ContinueOnError)
	registerFeedFlags(fs, &f)
	err := fs.Parse([]string{"--diff-prev", prev, "--diff-next", next, "unexpected", "--max-drop-ratio", "0/1"})
	if err != nil {
		t.Fatal(err)
	}
	if handled, code := f.artifacts(fs); !handled || code != 1 {
		t.Errorf("unexpected positional args: handled=%v code=%d, want true/1", handled, code)
	}
}

func TestSignedFeed(t *testing.T) {
	f := feedFlags(t)
	f.manifestOut = f.targetOutput + ".manifest"
	f.keyFile = f.targetOutput + ".key"
	key := strings.Repeat("12", 32)
	for path, data := range map[string]string{f.keyFile: key + "\n", f.gobgpExcludeFile: "192.0.2.0/24"} {
		err := os.WriteFile(path, []byte(data), 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{f.keyFile, f.targetOutput} {
		conflict := f
		conflict.manifestOut = path
		if conflict.checkPaths() == nil {
			t.Fatal("accepted conflicting paths")
		}
	}
	err := runTarget(t.Context(), f, slog.New(slog.DiscardHandler), feedPrefixes(t, "2001:db8::1/128"))
	if err != nil {
		t.Fatal(err)
	}
	f.verifyManifest, f.verifyFeed, f.manifestOut = f.manifestOut, f.targetOutput, ""
	handled, err := f.processArtifacts()
	if !handled || err != nil {
		t.Fatal(err)
	}
	err = os.Chmod(f.keyFile, 0o400)
	if err != nil {
		t.Fatal(err)
	}
	if f.verify() == nil {
		t.Fatal("accepted wrong mode")
	}
	f.keyFile = ""
	t.Setenv("GEOROUTE_MANIFEST_KEY_HEX", key)
	err = f.verify()
	if err != nil {
		t.Fatal(err)
	}
}

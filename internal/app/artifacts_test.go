package app

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiffCLI(t *testing.T) {
	dir := t.TempDir()
	prev, next := filepath.Join(dir, "prev"), filepath.Join(dir, "next")
	for path, s := range map[string]string{prev: "192.0.2.0/31", next: "192.0.2.1/32"} {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for limit, want := range map[string]int{
		"1/2":                                0,
		"1/3":                                1,
		"9007199254740991/18014398509481984": 1,
		"1/0":                                1,
		"0.5":                                1,
		"":                                   1,
	} {
		var f Flags
		fs := flag.NewFlagSet("diff", flag.ContinueOnError)
		RegisterFeedFlags(fs, &f)
		if err := fs.Parse([]string{"--diff-prev", prev, "--diff-next", next, "--max-drop-ratio", limit}); err != nil {
			t.Fatal(err)
		}
		if handled, code := f.HandleArtifacts(fs); !handled || code != want {
			t.Errorf("limit %q: handled=%t code=%d, want %d", limit, handled, code, want)
		}
	}

	var f Flags
	fs := flag.NewFlagSet("diff-positional", flag.ContinueOnError)
	RegisterFeedFlags(fs, &f)
	if err := fs.Parse([]string{"--diff-prev", prev, "--diff-next", next, "unexpected", "--max-drop-ratio", "0/1"}); err != nil {
		t.Fatal(err)
	}
	if handled, code := f.HandleArtifacts(fs); !handled || code != 1 {
		t.Errorf("unexpected positional args: handled=%v code=%d, want true/1", handled, code)
	}
}

func TestSignedFeed(t *testing.T) {
	f := testFeedFlags(t)
	f.ManifestOut = f.TargetOutput + ".manifest"
	f.KeyFile = f.TargetOutput + ".key"
	key := strings.Repeat("12", 32)
	for path, data := range map[string]string{f.KeyFile: key + "\n", f.GoBGPExcludeFile: "192.0.2.0/24"} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{f.KeyFile, f.TargetOutput} {
		conflict := f
		conflict.ManifestOut = path
		if conflict.CheckArtifactPaths() == nil {
			t.Fatal("accepted conflicting paths")
		}
	}
	if err := runTarget(t.Context(), f, discardLogger(), feedPrefixes(t, "2001:db8::1/128")); err != nil {
		t.Fatal(err)
	}
	f.VerifyManifest, f.VerifyFeed, f.ManifestOut = f.ManifestOut, f.TargetOutput, ""
	handled, err := f.ProcessArtifacts()
	if !handled || err != nil {
		t.Fatalf("ProcessArtifacts verify: handled=%t err=%v", handled, err)
	}
	if err := os.Chmod(f.KeyFile, 0o400); err != nil {
		t.Fatal(err)
	}
	if f.VerifySignedFeed() == nil {
		t.Fatal("accepted non-0600 key mode")
	}
	f.KeyFile = ""
	t.Setenv("GEOROUTE_MANIFEST_KEY_HEX", key)
	if err := f.VerifySignedFeed(); err != nil {
		t.Fatal(err)
	}
}

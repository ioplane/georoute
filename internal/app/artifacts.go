package app

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/extras"
	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/gobgp"
	"github.com/ioplane/georoute/internal/manifest"
	"github.com/ioplane/georoute/internal/ripe"
)

const (
	maxManifestKeyBytes  = 65
	maxManifestFileBytes = 4096
)

var fractionPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)/[1-9][0-9]*$`)

// RegisterArtifacts binds offline manifest and CIDR-diff flags onto fs.
func (f *ArtifactFlags) RegisterArtifacts(fs *flag.FlagSet) {
	fs.StringVar(&f.ManifestOut, "manifest-out", "", "signed GoBGP manifest path")
	fs.StringVar(&f.KeyFile, "manifest-key-file", "", "0600 hex key file")
	fs.StringVar(&f.VerifyManifest, "verify-manifest", "", "manifest to verify")
	fs.StringVar(&f.VerifyFeed, "verify-feed", "", "JSON feed to authenticate")
	fs.StringVar(&f.DiffPrev, "diff-prev", "", "previous CIDR list")
	fs.StringVar(&f.DiffNext, "diff-next", "", "next CIDR list")
	fs.StringVar(&f.MaxDrop, "max-drop-ratio", "", "maximum removed address fraction (num/den)")
}

// HandleArtifacts processes positional argument rejection and offline --verify-* / --diff-* commands.
func (f *Flags) HandleArtifacts(fs *flag.FlagSet) (bool, int) {
	var err error
	if fs.NArg() > 0 {
		err = fmt.Errorf("%w: unexpected positional arguments: %v", gobgp.ErrFeed, fs.Args())
	}
	fs.Visit(func(opt *flag.Flag) {
		if err != nil {
			return
		}
		switch opt.Name {
		case "manifest-out", "manifest-key-file", "verify-manifest", "verify-feed",
			"diff-prev", "diff-next", "max-drop-ratio", "gobgp-family":
			if opt.Value.String() == "" {
				err = fmt.Errorf("%w: empty --%s", gobgp.ErrFeed, opt.Name)
			}
		}
	})
	if err == nil {
		handled, runErr := f.ProcessArtifacts()
		if runErr == nil {
			return handled, 0
		}
		err = runErr
	}
	_, _ = fmt.Fprintln(os.Stderr, err) // fail-silent-ok: exits with failure

	if errors.Is(err, ErrInvalidStartup) {
		return true, 2
	}

	return true, 1
}

// ProcessArtifacts dispatches offline CIDR diffing, signed manifest verification, or manifest path validation.
func (f *Flags) ProcessArtifacts() (bool, error) {
	diff := f.DiffPrev != "" || f.DiffNext != "" || f.MaxDrop != ""
	verify := f.VerifyManifest != "" || f.VerifyFeed != ""
	switch {
	case diff:
		return true, f.executeDiffArtifacts(verify)
	case verify:
		return true, f.executeVerifyArtifacts()
	case f.ManifestOut != "" || f.KeyFile != "":
		return f.validateManifestOutputFlags()
	default:
		return false, nil
	}
}

func (f *Flags) executeDiffArtifacts(verify bool) error {
	if verify || f.ManifestOut != "" || f.KeyFile != "" || f.DiffPrev == "" || f.DiffNext == "" {
		return fmt.Errorf("%w: expected only a pair of CIDR files and optional limit", gobgp.ErrFeed)
	}

	return f.runDiff()
}

func (f *Flags) executeVerifyArtifacts() error {
	if f.ManifestOut != "" || f.VerifyManifest == "" || f.VerifyFeed == "" {
		return fmt.Errorf("%w: expected manifest and feed", gobgp.ErrFeed)
	}

	return f.VerifySignedFeed()
}

func (f *Flags) validateManifestOutputFlags() (bool, error) {
	if err := f.CheckArtifactPaths(); err != nil {
		return true, err
	}
	if f.ManifestOut == "" {
		return true, fmt.Errorf("%w: missing manifest operation", gobgp.ErrFeed)
	}
	if f.Target != TargetGoBGPFeed || f.ManifestOut == TargetOutputStdout {
		return true, fmt.Errorf("%w: expected a separate GoBGP manifest path", gobgp.ErrFeed)
	}

	return false, nil
}

// CheckArtifactPaths rejects shared paths before the first lock or cache write.
func (f *Flags) CheckArtifactPaths() error {
	type file struct{ flag, path string }
	files := []file{
		{"frr-conf", f.FRRConf},
		{"lock-file", f.LockFile},
		{"cache-file", f.CacheFile},
		{"last-success-file", f.LastSuccessFile},
		{"extras-v4-file", f.ExtrasV4File},
		{"extras-v6-file", f.ExtrasV6File},
		{"bgptools-output", f.BGPToolsOutput},
		{"gobgp-exclude-file", f.GoBGPExcludeFile},
		{"manifest-key-file", f.KeyFile},
		{"manifest-out", f.ManifestOut},
	}
	if f.TargetOutput != TargetOutputStdout {
		files = append(files, file{"target-output", f.TargetOutput})
	}
	if f.BGPToolsCache != "" {
		for _, name := range []string{"asns.csv", "table.jsonl"} {
			files = append(files, file{"bgptools-cache-dir", filepath.Join(f.BGPToolsCache, name)})
		}
	}
	seen := make(map[string]string, len(files))
	for _, item := range files {
		if item.path == "" {
			continue
		}
		path, err := canonicalPath(item.path)
		if err != nil {
			return fmt.Errorf("%w: resolve --%s: %w", ErrInvalidStartup, item.flag, err)
		}
		if other, ok := seen[path]; ok {
			return fmt.Errorf("%w: --%s and --%s resolve to the same path", ErrInvalidStartup, other, item.flag)
		}
		seen[path] = item.flag
	}

	return nil
}

func canonicalPath(path string) (string, error) {
	if !filepath.IsAbs(path) {
		wd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("get working directory: %w", err)
		}
		// Preserve ".." until EvalSymlinks resolves links in both PWD and path.
		path = wd + string(filepath.Separator) + path
	}
	// Lstat distinguishes dangling links from missing files.
	var suffix string
	for {
		_, err := os.Lstat(path)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("inspect path: %w", err)
		}
		dir, base := filepath.Split(path)
		if base == ".." {
			return "", fmt.Errorf("cannot resolve .. through a missing directory: %w", err)
		}
		suffix = filepath.Join(base, suffix)
		path = strings.TrimRight(dir, string(filepath.Separator))
		if path == "" {
			path = string(filepath.Separator)
		}
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve symlinks: %w", err)
	}

	return filepath.Join(resolved, suffix), nil
}

// LoadKey loads and parses the 32-byte hex HMAC-SHA-256 manifest key from KeyFile or GEOROUTE_MANIFEST_KEY_HEX.
func (f *ArtifactFlags) LoadKey() (*manifest.Key, error) {
	var raw []byte
	if f.KeyFile != "" {
		var err error
		raw, err = fsio.ReadRegularBounded(f.KeyFile, maxManifestKeyBytes, true)
		if err != nil {
			return nil, fmt.Errorf("read manifest key: %w", err)
		}
	} else {
		raw = []byte(os.Getenv("GEOROUTE_MANIFEST_KEY_HEX"))
	}
	defer clear(raw)

	k, err := manifest.ParseKey(bytes.TrimSuffix(raw, []byte("\n")))
	if err != nil {
		return nil, fmt.Errorf("manifest key: %w", err)
	}

	return k, nil
}

// VerifySignedFeed authenticates VerifyFeed against VerifyManifest using LoadKey.
func (f *ArtifactFlags) VerifySignedFeed() error {
	k, err := f.LoadKey()
	if err != nil {
		return err
	}
	defer k.Zero()

	feed, err := fsio.ReadRegularBounded(f.VerifyFeed, ripe.MaxBodyBytes, false)
	if err != nil {
		return fmt.Errorf("read feed: %w", err)
	}
	raw, err := fsio.ReadRegularBounded(f.VerifyManifest, maxManifestFileBytes, false)
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	if err := k.Verify(feed, raw); err != nil {
		return fmt.Errorf("verify: %w", err)
	}

	return nil
}

// WriteSignedOutput signs candidate and checks cancellation before publishing the feed and manifest.
func (f *Flags) WriteSignedOutput(ctx context.Context, candidate string) error {
	if len(candidate) >= ripe.MaxBodyBytes {
		return fmt.Errorf("%w: signed feed exceeds size limit", gobgp.ErrFeed)
	}
	k, err := f.LoadKey()
	if err != nil {
		return err
	}
	defer k.Zero()

	return f.signAndPublish(ctx, candidate, k.Sign)
}

func (f *Flags) signAndPublish(ctx context.Context, candidate string, sign func([]byte) ([]byte, error)) error {
	raw, err := sign([]byte(candidate))
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}
	if err = ctx.Err(); err != nil {
		return fmt.Errorf("publish signed output: %w", err)
	}
	if err = WriteTargetOutput(f.TargetOutput, candidate); err != nil {
		return err
	}

	return WriteTargetOutput(f.ManifestOut, string(raw))
}

func (f *Flags) runDiff() error {
	var limit big.Rat
	if f.MaxDrop != "" {
		if !fractionPattern.MatchString(f.MaxDrop) {
			return fmt.Errorf("%w: expected num/den", gobgp.ErrFeed)
		}
		if _, ok := limit.SetString(f.MaxDrop); !ok || limit.Num().Cmp(limit.Denom()) > 0 {
			return fmt.Errorf("%w: invalid drop limit", gobgp.ErrFeed)
		}
	}
	prev, err := extras.ReadCanonicalCIDRs(f.DiffPrev)
	if err != nil {
		return fmt.Errorf("read diff-prev: %w", err)
	}
	next, err := extras.ReadCanonicalCIDRs(f.DiffNext)
	if err != nil {
		return fmt.Errorf("read diff-next: %w", err)
	}
	d, err := cover.Diff(prev, next)
	if err != nil {
		return fmt.Errorf("diff covers: %w", err)
	}
	data, err := d.CanonicalJSON()
	if err != nil {
		return fmt.Errorf("canonical diff json: %w", err)
	}
	if err := WriteTargetOutput(TargetOutputStdout, string(data)); err != nil {
		return err
	}
	if f.MaxDrop != "" && d.DropRatio.Cmp(&limit) > 0 {
		return fmt.Errorf("%w: drop ratio %s exceeds %s", gobgp.ErrFeed, d.DropRatio, &limit)
	}

	return nil
}

// WriteTargetOutput writes contents with a trailing newline to stdout ("-" or "") or atomically to path.
func WriteTargetOutput(path, contents string) error {
	if path == "" || path == TargetOutputStdout {
		if _, err := fmt.Fprintln(os.Stdout, contents); err != nil {
			return fmt.Errorf("write stdout: %w", err)
		}

		return nil
	}
	if err := fsio.AtomicWrite(path, []byte(contents+"\n")); err != nil {
		return fmt.Errorf("write target output: %w", err)
	}

	return nil
}

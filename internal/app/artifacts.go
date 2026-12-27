package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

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

var (
	fractionPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)/[1-9][0-9]*$`)
	errFeedRollback = errors.New("feed rollback failed")
)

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
	_, err := f.artifactPaths(nil, nil)

	return err
}

type artifactFile struct {
	root       *os.Root
	flag, path string
}

func (f *Flags) artifactPaths(feed, signed *os.Root) ([]artifactPath, error) {
	if err := f.validateSignedDestination(); err != nil {
		return nil, err
	}
	outputs := []artifactFile{
		{nil, "last-success-file", f.LastSuccessFile},
		{nil, "bgptools-output", f.BGPToolsOutput},
		{nil, "manifest-key-file", f.KeyFile},
		{signed, "manifest-out", f.ManifestOut},
	}
	if f.TargetOutput != TargetOutputStdout {
		outputs = append(outputs, artifactFile{feed, "target-output", f.TargetOutput})
	}
	others := []artifactFile{
		{nil, "frr-conf", f.FRRConf},
		{nil, "lock-file", f.LockFile},
		{nil, "cache-file", f.CacheFile},
		{nil, "extras-v4-file", f.ExtrasV4File},
		{nil, "extras-v6-file", f.ExtrasV6File},
		{nil, "gobgp-exclude-file", f.GoBGPExcludeFile},
	}
	if f.BGPToolsCache != "" {
		for _, name := range []string{"asns.csv", "table.jsonl"} {
			others = append(others, artifactFile{nil, "bgptools-cache-dir", filepath.Join(f.BGPToolsCache, name)})
		}
	}
	seen, err := resolveArtifacts(make([]artifactPath, 0, len(outputs)+len(others)), outputs)
	if err != nil {
		return nil, err
	}
	if err = checkCacheDir("sources-cache-dir", f.Multi.SourcesCacheDir, seen); err != nil {
		return nil, err
	}
	if err = checkCacheDir("bgptools-cache-dir", f.BGPToolsCache, seen); err != nil {
		return nil, err
	}

	return resolveArtifacts(seen, others)
}

func resolveArtifacts(seen []artifactPath, files []artifactFile) ([]artifactPath, error) {
	for _, item := range files {
		if item.path == "" {
			continue
		}
		path, err := item.resolve()
		if err != nil {
			return nil, fmt.Errorf("%w: resolve --%s: %w", ErrInvalidStartup, item.flag, err)
		}
		for _, other := range seen {
			if path.conflicts(other) {
				return nil, fmt.Errorf("%w: conflicting paths for --%s and --%s", ErrInvalidStartup, other.flag, item.flag)
			}
		}
		seen = append(seen, path)
	}

	return seen, nil
}

type artifactPath struct {
	dir       os.FileInfo
	info      os.FileInfo
	flag      string
	canonical string
	base      string
}

func (a artifactFile) resolve() (artifactPath, error) {
	canonical, err := canonicalPath(a.path)
	if err != nil {
		return artifactPath{}, err
	}
	parent, base, err := fsio.SplitParent(a.path)
	if err != nil {
		return artifactPath{}, fmt.Errorf("split path: %w", err)
	}
	var dir os.FileInfo
	stat, name := os.Stat, a.path
	if a.root != nil {
		dir, err = pinnedParent(a.root, parent)
		stat, name = a.root.Lstat, base
	} else {
		dir, err = statOptional(os.Stat, parent)
	}
	if err != nil {
		return artifactPath{}, fmt.Errorf("stat parent: %w", err)
	}
	info, err := statOptional(stat, name)
	if err != nil {
		return artifactPath{}, err
	}

	return artifactPath{dir: dir, info: info, flag: a.flag, canonical: canonical, base: base}, nil
}

func statOptional(stat func(string) (os.FileInfo, error), name string) (os.FileInfo, error) {
	info, err := stat(name)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat %s: %w", name, err)
	}

	return info, nil
}

func (a artifactPath) conflicts(b artifactPath) bool {
	if a.canonical == b.canonical || (a.info != nil && b.info != nil && os.SameFile(a.info, b.info)) {
		return true
	}
	if a.dir == nil || b.dir == nil || !os.SameFile(a.dir, b.dir) {
		return false
	}
	// Filesystems can normalize Unicode names before comparing them.
	nonASCII := func(r rune) bool { return r >= utf8.RuneSelf }

	return strings.EqualFold(a.base, b.base) || strings.ContainsFunc(a.base, nonASCII) ||
		strings.ContainsFunc(b.base, nonASCII)
}

func checkCacheDir(flagName, dir string, paths []artifactPath) error {
	if dir == "" {
		return nil
	}
	if err := excludeCache(flagName, dir, paths); err != nil {
		return err
	}
	// Provider downloads and bgp.tools also construct paths with Clean or Join.
	if cleaned := filepath.Clean(dir); cleaned != dir {
		return excludeCache(flagName, cleaned, paths)
	}

	return nil
}

func excludeCache(flagName, dir string, paths []artifactPath) error {
	cache, err := canonicalPath(dir)
	if err != nil {
		return fmt.Errorf("%w: resolve --%s: %w", ErrInvalidStartup, flagName, err)
	}
	info, err := statOptional(os.Stat, dir)
	if err != nil {
		return fmt.Errorf("%w: inspect --%s: %w", ErrInvalidStartup, flagName, err)
	}
	for _, path := range paths {
		inside, checkErr := path.inCache(cache, info)
		if checkErr != nil {
			return fmt.Errorf("%w: inspect --%s: %w", ErrInvalidStartup, path.flag, checkErr)
		}
		if inside {
			return fmt.Errorf("%w: --%s overlaps --%s", ErrInvalidStartup, path.flag, flagName)
		}
	}

	return nil
}

func (a artifactPath) inCache(cache string, info os.FileInfo) (bool, error) {
	if a.canonical == cache || (info != nil && a.dir != nil && os.SameFile(info, a.dir)) {
		return true, nil
	}
	// Compare ancestors as well: a bind mount can hide the cache path prefix.
	for dir := filepath.Dir(a.canonical); ; dir = filepath.Dir(dir) {
		if dir == cache {
			return true, nil
		}
		if info != nil {
			parent, err := statOptional(os.Stat, dir)
			if err != nil {
				return false, err
			}
			if parent != nil && os.SameFile(info, parent) {
				return true, nil
			}
		}
		if dir == filepath.Dir(dir) {
			return false, nil
		}
	}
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

	readManifest := artifactReader(f.VerifyManifest, maxManifestFileBytes)
	readFeed := artifactReader(f.VerifyFeed, ripe.MaxBodyBytes)
	if err := k.VerifyPair(readManifest, readFeed); err != nil {
		return fmt.Errorf("verify signed feed: %w", err)
	}

	return nil
}

func artifactReader(path string, limit int64) func() ([]byte, error) {
	return func() ([]byte, error) {
		data, err := fsio.ReadRegularBounded(path, limit, false)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}

		return data, nil
	}
}

type pairOps struct {
	rename   func(*os.Root, string, string) error
	syncDir  func(*os.Root) error
	syncFile func(*os.File) error
}

type pairFile struct {
	dir    *os.Root
	base   string
	staged string
}

// WriteSignedOutput publishes the feed first and commits the pair with the manifest rename.
func (f *Flags) WriteSignedOutput(ctx context.Context, candidate string) error {
	ops := pairOps{rename: (*os.Root).Rename, syncDir: fsio.SyncParent, syncFile: (*os.File).Sync}

	return f.writeSignedOutput(ctx, candidate, ops)
}

func (f *Flags) writeSignedOutput(ctx context.Context, candidate string, ops pairOps) error {
	before, err := f.artifactPaths(nil, nil)
	if err != nil {
		return err
	}
	if f.ManifestOut == "" || f.ManifestOut == TargetOutputStdout {
		return fmt.Errorf("%w: expected a separate GoBGP manifest path", ErrInvalidStartup)
	}
	if len(candidate) >= ripe.MaxBodyBytes {
		return fmt.Errorf("%w: signed feed exceeds size limit", gobgp.ErrFeed)
	}
	k, err := f.LoadKey()
	if err != nil {
		return err
	}
	defer k.Zero()

	return ops.signAndPublish(ctx, f, before, candidate, k.Sign)
}

func (ops pairOps) signAndPublish(
	ctx context.Context,
	f *Flags,
	before []artifactPath,
	candidate string,
	sign func([]byte) ([]byte, error),
) error {
	feed := []byte(candidate + "\n")
	raw, err := sign(feed)
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}
	if err = ctx.Err(); err != nil {
		return fmt.Errorf("publish signed output: %w", err)
	}

	return ops.publishPair(f, before, feed, append(raw, '\n'))
}

func (ops pairOps) publishPair(f *Flags, before []artifactPath, data, signature []byte) error {
	root, base, err := fsio.OpenParent(f.TargetOutput)
	if err != nil {
		return fmt.Errorf("open feed directory: %w", err)
	}
	feed := pairFile{dir: root, base: base}
	parent, name, err := fsio.SplitParent(f.ManifestOut)
	if err != nil {
		return errors.Join(fmt.Errorf("split manifest path: %w", err), root.Close())
	}
	signed := pairFile{dir: root, base: name}
	if root.Name() != parent {
		signed.dir, signed.base, err = fsio.OpenParent(f.ManifestOut)
		if err != nil {
			return errors.Join(fmt.Errorf("open manifest directory: %w", err), root.Close())
		}
	}
	err = f.checkPinnedPaths(feed.dir, signed.dir, before)
	if err == nil {
		err = ops.stagePair(&feed, &signed, data, signature)
	}
	if err == nil {
		err = ops.commitPair(&feed, &signed, ".georoute-prev-"+rand.Text())
	}
	err = errors.Join(err, fsio.RemoveTemp(signed.dir.Remove, signed.staged), fsio.RemoveTemp(root.Remove, feed.staged))
	if signed.dir != root {
		err = errors.Join(err, signed.dir.Close())
	}

	return errors.Join(err, root.Close())
}

func (f *Flags) checkPinnedPaths(feed, signed *os.Root, before []artifactPath) error {
	current, err := f.artifactPaths(feed, signed)
	if err != nil {
		return err
	}
	// Both passes enumerate the same flags in the same order.
	for i, old := range before {
		if i >= len(current) || current[i].flag != old.flag {
			return fmt.Errorf("%w: artifact list changed during signing", ErrInvalidStartup)
		}
		if old.dir != nil && (current[i].dir == nil || !os.SameFile(old.dir, current[i].dir)) {
			return fmt.Errorf("%w: parent of --%s changed during signing", ErrInvalidStartup, old.flag)
		}
	}

	return nil
}

func pinnedParent(root *os.Root, path string) (os.FileInfo, error) {
	pinned, err := root.Stat(".")
	if err != nil {
		return nil, fmt.Errorf("stat pinned directory %s: %w", path, err)
	}
	current, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat directory %s: %w", path, err)
	}
	if !os.SameFile(pinned, current) {
		return nil, fmt.Errorf("%w: directory changed before staging: %s", ErrInvalidStartup, path)
	}

	return pinned, nil
}

func (ops pairOps) stagePair(feed, signed *pairFile, data, signature []byte) error {
	var err error
	feed.staged, err = fsio.StageFile(feed.dir, feed.base, data, ops.syncFile)
	if err != nil {
		return fmt.Errorf("stage feed: %w", err)
	}
	signed.staged, err = fsio.StageFile(signed.dir, signed.base, signature, ops.syncFile)
	if err != nil {
		return fmt.Errorf("stage manifest: %w", err)
	}

	return nil
}

func (ops pairOps) commitPair(feed, signed *pairFile, previous string) error {
	// Keep the old inode until the manifest commits. The writer holds the run lock.
	if err := feed.dir.Link(feed.base, previous); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("snapshot feed: %w", err)
		}
		previous = ""
	}
	if err := ops.rename(feed.dir, feed.staged, feed.base); err != nil {
		return errors.Join(fmt.Errorf("publish feed: %w", err), fsio.RemoveTemp(feed.dir.Remove, previous))
	}
	feed.staged = ""
	if err := checkPublishedFeed(feed, signed); err != nil {
		return errors.Join(err, ops.restoreFeed(feed, previous))
	}
	if err := ops.rename(signed.dir, signed.staged, signed.base); err != nil {
		return errors.Join(fmt.Errorf("publish manifest: %w", err), ops.restoreFeed(feed, previous))
	}
	signed.staged = ""

	err := errors.Join(fsio.RemoveTemp(feed.dir.Remove, previous), ops.syncDir(feed.dir))
	if signed.dir != feed.dir {
		err = errors.Join(err, ops.syncDir(signed.dir))
	}

	return err
}

func checkPublishedFeed(feed, signed *pairFile) error {
	published, err := feed.dir.Stat(feed.base)
	if err != nil {
		return fmt.Errorf("stat published feed: %w", err)
	}
	destination, err := statOptional(signed.dir.Stat, signed.base)
	if err != nil {
		return fmt.Errorf("stat manifest destination: %w", err)
	}
	if destination != nil && os.SameFile(published, destination) {
		return fmt.Errorf("%w: --manifest-out aliases the published feed", ErrInvalidStartup)
	}

	return nil
}

func (ops pairOps) restoreFeed(feed *pairFile, previous string) error {
	var err error
	if previous == "" {
		err = feed.dir.Remove(feed.base)
	} else {
		// Leave the snapshot available for recovery if the restore fails.
		err = ops.rename(feed.dir, previous, feed.base)
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errFeedRollback, err)
	}
	if syncErr := ops.syncDir(feed.dir); syncErr != nil {
		return fmt.Errorf("%w: %w", errFeedRollback, syncErr)
	}

	return nil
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

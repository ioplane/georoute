package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/frr"
	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/gobgp"
	"github.com/ioplane/georoute/internal/manifest"
	"github.com/ioplane/georoute/internal/ocserv"
	"github.com/ioplane/georoute/internal/providers"
	"github.com/ioplane/georoute/internal/ripe"
)

const (
	maxManifestKeyBytes  = 65
	maxManifestFileBytes = 4096
	frrLockArtifact      = "frr-conf (" + frr.SharedLockName + ")"
)

var (
	fractionPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)/[1-9][0-9]*$`)
	errFeedRollback = errors.New("feed rollback failed")
)

// RegisterArtifacts binds offline manifest and CIDR-diff flags onto fs.
func (f *ArtifactFlags) RegisterArtifacts(fs *flag.FlagSet) {
	fs.StringVar(&f.ManifestOut, "manifest-out", "", "signed manifest path")
	fs.StringVar(&f.KeyFile, "manifest-key-file", "", "0600 hex key file")
	fs.StringVar(&f.VerifyManifest, "verify-manifest", "", "manifest to verify")
	fs.StringVar(&f.VerifyFeed, "verify-feed", "", "GoBGP feed or ocserv profile to authenticate")
	fs.StringVar(&f.DiffPrev, "diff-prev", "", "previous CIDR list or GoBGP v2 feed")
	fs.StringVar(&f.DiffNext, "diff-next", "", "next CIDR list or GoBGP v2 feed")
	fs.StringVar(&f.MaxDrop, "max-drop-ratio", "", "maximum removed address fraction (num/den)")
}

// HandleArtifacts processes positional argument rejection and offline --verify-* / --diff-* commands.
func (f *Flags) HandleArtifacts(ctx context.Context, fs *flag.FlagSet) (bool, int) {
	var countrySet bool
	err := validateExplicitArtifactFlags(fs)
	if err == nil && fs.NArg() > 0 {
		err = fmt.Errorf("%w: unexpected positional arguments: %v", gobgp.ErrFeed, fs.Args())
	}
	fs.Visit(func(opt *flag.Flag) {
		if err != nil {
			return
		}
		if err = f.validateOcservOption(opt); err != nil {
			return
		}
		if !f.Breaker.Enabled && strings.HasPrefix(opt.Name, "circuit-breaker-") {
			err = fmt.Errorf("%w: --%s requires --circuit-breaker", ErrInvalidStartup, opt.Name)

			return
		}
		switch opt.Name {
		case "country":
			countrySet = true
		case "manifest-out", "manifest-key-file", "verify-manifest", "verify-feed",
			"diff-prev", "diff-next", "max-drop-ratio", "gobgp-family":
			if opt.Value.String() == "" {
				err = fmt.Errorf("%w: empty --%s", gobgp.ErrFeed, opt.Name)
			}
		}
	})
	if err == nil {
		handled, runErr := f.processCLIArtifacts(ctx, countrySet)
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

func (f *Flags) processCLIArtifacts(ctx context.Context, countrySet bool) (bool, error) {
	if f.VerifyFeed == "" || (f.GoBGPSchemaVersion != "2" && f.Target != TargetOcserv) {
		return f.ProcessArtifacts(ctx)
	}
	// The publisher's default country is not an offline verification constraint.
	config := *f
	if !countrySet {
		config.Country = ""
	} else if config.Country == "" {
		return true, fmt.Errorf("%w: empty --country", ErrInvalidStartup)
	}
	return config.ProcessArtifacts(ctx)
}

// ProcessArtifacts dispatches offline CIDR diffing, signed manifest verification, or manifest path validation.
func (f *Flags) ProcessArtifacts(ctx context.Context) (bool, error) {
	if err := f.validateSchemaFlags(); err != nil {
		return true, err
	}
	diff := f.DiffPrev != "" || f.DiffNext != "" || f.MaxDrop != ""
	verify := f.VerifyManifest != "" || f.VerifyFeed != ""
	switch {
	case diff:
		return true, f.executeDiffArtifacts(ctx, verify)
	case verify:
		return true, f.executeVerifyArtifacts()
	case f.ManifestOut != "" || f.KeyFile != "":
		return f.validateManifestOutputFlags()
	default:
		return false, nil
	}
}

func (f *Flags) executeDiffArtifacts(ctx context.Context, verify bool) error {
	if verify || f.ManifestOut != "" || f.KeyFile != "" || f.DiffPrev == "" || f.DiffNext == "" {
		return fmt.Errorf("%w: expected two snapshots and an optional limit", gobgp.ErrFeed)
	}

	return f.runDiff(ctx)
}

func (f *Flags) isGoBGPV1() bool {
	return f.Target == TargetGoBGPFeed && (f.GoBGPSchemaVersion == "" || f.GoBGPSchemaVersion == "1") &&
		(f.GoBGPFormat == "" || f.GoBGPFormat == "json")
}

// Resolve the domain from trusted configuration before opening any artifact.
func (f *Flags) manifestDomain() (manifest.Domain, error) {
	switch {
	case f.isGoBGPV1():
		return manifest.DomainGoBGPV1, nil
	case f.Target == TargetGoBGPFeed && f.GoBGPSchemaVersion == "2":
		switch f.GoBGPFormat {
		case "", "json":
			return manifest.DomainGoBGPV2JSON, nil
		case formatNDJSON:
			return manifest.DomainGoBGPV2NDJSON, nil
		}
	case f.Target == TargetOcserv && f.GoBGPFormat == "" && f.GoBGPSchemaVersion == "":
		return manifest.DomainOcservV1, nil
	}

	return "", fmt.Errorf("%w: unsupported manifest target %q, schema %q, format %q",
		ErrInvalidStartup, f.Target, f.GoBGPSchemaVersion, f.GoBGPFormat)
}

func (f *Flags) executeVerifyArtifacts() error {
	if f.ManifestOut != "" || f.VerifyManifest == "" || f.VerifyFeed == "" {
		return fmt.Errorf("%w: expected manifest and feed", gobgp.ErrFeed)
	}

	return f.VerifySignedFeed()
}

// VerifySignedFeed selects the offline domain before loading the key or feed.
func (f *Flags) VerifySignedFeed() error {
	config := *f
	if config.Target == "" {
		config.Target = TargetGoBGPFeed
	}
	domain, err := config.manifestDomain()
	if err != nil {
		return err
	}

	if config.Target == TargetOcserv && config.OcservGroup != "" && !ocserv.ValidGroup(config.OcservGroup) {
		return fmt.Errorf("%w: invalid ocserv group", ErrInvalidStartup)
	}
	if (config.GoBGPSchemaVersion == "2" || config.Target == TargetOcserv) && config.Country != "" {
		if err = ValidateCountry(config.Country); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidStartup, err)
		}
	}
	return f.verifyArtifact(domain, strings.ToUpper(config.Country), config.OcservGroup)
}

func (f *Flags) validateManifestOutputFlags() (bool, error) {
	if _, err := f.manifestDomain(); err != nil {
		return true, err
	}
	if err := f.CheckArtifactPaths(); err != nil {
		return true, err
	}
	if f.ManifestOut == "" {
		return true, fmt.Errorf("%w: missing manifest operation", gobgp.ErrFeed)
	}
	if f.ManifestOut == TargetOutputStdout {
		return true, fmt.Errorf("%w: expected a separate manifest path", gobgp.ErrFeed)
	}

	return false, nil
}

// CheckArtifactPaths rejects shared paths and records the physical state directory for this cycle.
func (f *Flags) CheckArtifactPaths() error {
	if err := f.validateBreaker(); err != nil {
		return err
	}
	if f.Breaker.Enabled {
		if err := f.breakerThresholds().Key.Validate(); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidStartup, err)
		}
	}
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
	if f.Target == TargetFRR {
		lock := filepath.Join(filepath.Dir(f.FRRConf), frr.SharedLockName)
		outputs = append(outputs, artifactFile{nil, frrLockArtifact, lock})
	}
	others := []artifactFile{
		{nil, "otlp-ca-file", f.OTLP.CAFile},
		{nil, "otlp-client-cert-file", f.OTLP.ClientCertFile},
		{nil, "otlp-client-key-file", f.OTLP.ClientKeyFile},
		{nil, "otlp-headers-file", f.OTLP.HeadersFile},
		{nil, "frr-conf", f.FRRConf},
		{nil, "lock-file", f.LockFile},
		{nil, "cache-file", f.CacheFile},
		{nil, "extras-v4-file", f.ExtrasV4File},
		{nil, "extras-v6-file", f.ExtrasV6File},
		{nil, "gobgp-exclude-file", f.GoBGPExcludeFile},
		{nil, "iosxe-exclude-file", f.IOSXEExcludeFile},
		{nil, "ocserv-exclude-file", f.OcservExcludeFile},
	}
	if filepath.IsAbs(f.IOSXEMgmtCIDRs) {
		others = append(others, artifactFile{nil, "iosxe-mgmt-cidrs", f.IOSXEMgmtCIDRs})
	}
	if filepath.IsAbs(f.OcservMgmtCIDRs) {
		others = append(others, artifactFile{nil, "ocserv-mgmt-cidrs", f.OcservMgmtCIDRs})
	}
	seen, err := resolveArtifacts(make([]artifactPath, 0, len(outputs)+len(others)), outputs)
	if err != nil {
		return nil, err
	}
	paths, err := resolveArtifacts(seen, others)
	if err != nil {
		return nil, err
	}
	paths, err = f.reserveCachePaths(paths, len(seen))
	if err != nil {
		return nil, err
	}
	if f.Breaker.Enabled || f.Target == TargetFRR {
		if err = f.checkPrivatePaths(paths); err != nil {
			return nil, err
		}
	}

	return paths, nil
}

func canonicalStateDir(dir string) (artifactPath, error) {
	// Resolve ancestor links physically, but keep the private directory itself link-free.
	dir = strings.TrimRight(dir, string(filepath.Separator))
	for strings.HasSuffix(dir, "/.") {
		dir = strings.TrimRight(strings.TrimSuffix(dir, "."), string(filepath.Separator))
	}
	if dir == "" {
		return artifactPath{}, fmt.Errorf("%w: invalid --%s", ErrInvalidStartup, breakerDirFlag)
	}
	info, err := statOptional(os.Lstat, dir)
	if err != nil {
		return artifactPath{}, fmt.Errorf("%w: inspect --%s: %w", ErrInvalidStartup, breakerDirFlag, err)
	}
	if info != nil && info.Mode()&os.ModeSymlink != 0 {
		return artifactPath{}, fmt.Errorf("%w: --%s must not be a symlink", ErrInvalidStartup, breakerDirFlag)
	}
	state, err := resolveDirectory(breakerDirFlag, dir)
	if err != nil {
		return artifactPath{}, fmt.Errorf("%w: resolve --%s: %w", ErrInvalidStartup, breakerDirFlag, err)
	}

	if (info == nil) != (state.info == nil) || (info != nil && !os.SameFile(info, state.info)) {
		return artifactPath{}, fmt.Errorf("%w: --%s changed during validation", ErrInvalidStartup, breakerDirFlag)
	}

	return state, nil
}

func (f *Flags) checkPrivatePaths(paths []artifactPath) error {
	for _, file := range []artifactFile{
		{nil, "iosxe-ssh-key-file", f.IOSXESSHKeyFile},
		{nil, "iosxe-known-hosts-file", f.IOSXEKnownHostsFile},
		{nil, "ipintel-token-file", f.IPIntelTokenFile},
		{nil, "ipintel-ca-file", f.IPIntelCAFile},
		{nil, "ipinfo-token-file", f.Multi.IPInfoTokenFile},
		{nil, "iplocate-token-file", f.Multi.IPLocateTokenFile},
		{nil, "ip2location-token-file", f.Multi.IP2LocationTokenFile},
	} {
		if file.path == "" {
			continue
		}
		resolved, resolveErr := file.resolve()
		if resolveErr != nil {
			return fmt.Errorf("%w: resolve --%s: %w", ErrInvalidStartup, file.flag, resolveErr)
		}
		for _, path := range paths {
			if path.flag == frrLockArtifact && path.conflicts(resolved) {
				return fmt.Errorf("%w: conflicting paths for --%s and --%s", ErrInvalidStartup, path.flag, file.flag)
			}
		}
		paths = append(paths, resolved)
	}
	if !f.Breaker.Enabled {
		return nil
	}

	return f.checkBreakerPaths(paths)
}

func (f *Flags) checkBreakerPaths(paths []artifactPath) error {
	state, err := canonicalStateDir(f.Breaker.StateDir)
	if err != nil {
		return err
	}
	for _, path := range paths {
		if state.conflicts(path) || state.overlappingTail(path) {
			return fmt.Errorf("%w: --%s overlaps --%s", ErrInvalidStartup, path.flag, breakerDirFlag)
		}
		if strings.HasPrefix(state.canonical, path.canonical+string(filepath.Separator)) {
			return fmt.Errorf("%w: --%s contains --%s", ErrInvalidStartup, path.flag, breakerDirFlag)
		}
	}
	if err = checkRIPECacheParents(state, f.CacheFile); err != nil {
		return err
	}
	if err = excludeCache(breakerDirFlag, state.canonical, paths, len(paths)); err != nil {
		return err
	}
	if err = checkBreakerCache(state, "sources-cache-dir", f.Multi.SourcesCacheDir); err != nil {
		return err
	}
	if err = checkBreakerCache(state, bgpToolsCacheFlag, f.BGPToolsCache); err != nil {
		return err
	}

	return f.Breaker.pinStateDir(state)
}

func checkRIPECacheParents(state artifactPath, cacheFile string) error {
	if cacheFile == "" {
		return nil
	}
	// RIPE stages in the cleaned directory but Rename replaces the final component without following it.
	parent, _, err := fsio.SplitParent(cacheFile)
	if err != nil {
		return fmt.Errorf("%w: split --cache-file: %w", ErrInvalidStartup, err)
	}
	for _, dir := range []string{filepath.Dir(cacheFile), parent} {
		resolved, resolveErr := resolveDirectory("cache-file", dir)
		if resolveErr != nil {
			return fmt.Errorf("%w: resolve --cache-file directory: %w", ErrInvalidStartup, resolveErr)
		}
		inside, checkErr := resolved.inCache(state.canonical, state.info)
		if checkErr != nil {
			return fmt.Errorf("%w: inspect --cache-file directory: %w", ErrInvalidStartup, checkErr)
		}
		if inside || state.conflicts(resolved) || state.containsTail(resolved) {
			return fmt.Errorf("%w: --cache-file overlaps --%s", ErrInvalidStartup, breakerDirFlag)
		}
	}

	return nil
}

// A pending seed can be reopened for evaluation but cannot authorize last-success.
type breakerDir struct {
	*artifactPath

	seedRoot    *artifactPath
	pendingSeed os.FileInfo
}

func (d *breakerDir) checkSeedRoot() error {
	if d.seedRoot == nil {
		return nil
	}

	return d.seedRoot.checkAncestor()
}

func (d *breakerDir) expected() artifactPath {
	path := *d.artifactPath
	if d.pendingSeed != nil {
		path.info = d.pendingSeed
	}

	return path
}

func (b *BreakerFlags) pinStateDir(state artifactPath) error {
	if b.checkedDir == nil {
		initial := &breakerDir{artifactPath: &state}
		if state.info == nil {
			initial.seedRoot = &state
		}
		b.checkedDir = new(atomic.Pointer[breakerDir])
		b.checkedDir.Store(initial)

		return nil
	}
	old := b.checkedDir.Load()
	// An intermediate or partially seeded directory could move under a replacement ancestor.
	if err := old.checkSeedRoot(); err != nil {
		return err
	}
	expected := old.expected()
	if expected.sameDirectory(state) {
		return nil
	}
	// A cache write can create intermediate directories before the first seed.
	if old.canonical != state.canonical || expected.info != nil || state.info != nil ||
		!strings.HasSuffix(old.base, "/"+state.base) {
		return fmt.Errorf("%w: --%s changed after validation", ErrInvalidStartup, breakerDirFlag)
	}
	if err := old.checkAncestor(); err != nil {
		return err
	}
	if !b.checkedDir.CompareAndSwap(old, &breakerDir{artifactPath: &state, seedRoot: old.seedRoot}) {
		return fmt.Errorf("%w: concurrent --%s change", ErrInvalidStartup, breakerDirFlag)
	}

	return nil
}

func (a artifactPath) checkAncestor() error {
	ancestor, err := os.Lstat(a.ancestorPath())
	if err != nil {
		return fmt.Errorf("%w: inspect --%s ancestor: %w", ErrInvalidStartup, breakerDirFlag, err)
	}
	if !os.SameFile(a.dir, ancestor) {
		return fmt.Errorf("%w: --%s ancestor changed after validation", ErrInvalidStartup, breakerDirFlag)
	}

	return nil
}

func (a artifactPath) ancestorPath() string {
	return filepath.Clean(strings.TrimSuffix(a.canonical, a.base))
}

func (a artifactPath) sameDirectory(b artifactPath) bool {
	if a.canonical != b.canonical {
		return false
	}
	if a.info != nil {
		return b.info != nil && os.SameFile(a.info, b.info)
	}

	return b.info == nil && a.base == b.base && os.SameFile(a.dir, b.dir)
}

// Missing descendants of the same directory may have different bind mount prefixes.
func (a artifactPath) overlappingTail(b artifactPath) bool {
	return a.containsTail(b) || b.containsTail(a)
}

func (a artifactPath) containsTail(b artifactPath) bool {
	return os.SameFile(a.dir, b.dir) && strings.HasPrefix(strings.ToLower(b.base), strings.ToLower(a.base)+"/")
}

func checkBreakerCache(state artifactPath, name, cache string) error {
	if cache == "" {
		return nil
	}
	for _, dir := range []string{cache, filepath.Clean(cache)} {
		resolved, err := resolveDirectory(name, dir)
		if err != nil {
			return fmt.Errorf("%w: resolve --%s: %w", ErrInvalidStartup, name, err)
		}
		if state.conflicts(resolved) || state.overlappingTail(resolved) {
			return fmt.Errorf("%w: --%s overlaps --%s", ErrInvalidStartup, name, breakerDirFlag)
		}
		if err = excludeCache(name, resolved.canonical, []artifactPath{state}, 1); err != nil {
			return err
		}
		if err = excludeCache(breakerDirFlag, state.canonical, []artifactPath{resolved}, 1); err != nil {
			return err
		}
	}

	return nil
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
	canonical, err := fsio.CanonicalPath(a.path)
	if err != nil {
		return artifactPath{}, fmt.Errorf("canonicalize path: %w", err)
	}
	parent, base, err := fsio.SplitParent(a.path)
	if err != nil {
		return artifactPath{}, fmt.Errorf("split path: %w", err)
	}
	var dir os.FileInfo
	stat, name := os.Stat, a.path
	if a.root != nil {
		dir, err = fsio.PinnedParent(a.root, parent)
		if errors.Is(err, fsio.ErrArtifact) {
			return artifactPath{}, fmt.Errorf("%w: %w", ErrInvalidStartup, err)
		}
		stat, name = a.root.Lstat, base
	} else {
		dir, err = statOptional(os.Stat, parent)
	}
	if err != nil {
		return artifactPath{}, fmt.Errorf("stat parent: %w", err)
	}
	if dir == nil {
		dir, base, err = existingAncestor(canonical)
		if err != nil {
			return artifactPath{}, err
		}
	}
	info, err := statOptional(stat, name)
	if err != nil {
		return artifactPath{}, err
	}

	return artifactPath{dir: dir, info: info, flag: a.flag, canonical: canonical, base: base}, nil
}

func resolveDirectory(flagName, path string) (artifactPath, error) {
	canonical, err := fsio.CanonicalPath(path)
	if err != nil {
		return artifactPath{}, fmt.Errorf("canonicalize directory: %w", err)
	}
	dir, base, err := existingAncestor(canonical)
	if err != nil {
		return artifactPath{}, err
	}
	info, err := statOptional(os.Lstat, canonical)
	if err != nil {
		return artifactPath{}, err
	}

	return artifactPath{dir: dir, info: info, flag: flagName, canonical: canonical, base: base}, nil
}

func existingAncestor(path string) (os.FileInfo, string, error) {
	parent, tail := filepath.Dir(path), filepath.Base(path)
	for {
		info, err := os.Stat(parent)
		if err == nil {
			return info, tail, nil
		}
		if !errors.Is(err, os.ErrNotExist) || parent == filepath.Dir(parent) {
			return nil, "", fmt.Errorf("inspect ancestor %s: %w", parent, err)
		}
		tail = filepath.Join(filepath.Base(parent), tail)
		parent = filepath.Dir(parent)
	}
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

func (f *Flags) reserveCachePaths(paths []artifactPath, outputs int) ([]artifactPath, error) {
	var previous string
	for _, cache := range []struct {
		flag, path string
		names      []string
	}{
		{bgpToolsCacheFlag, f.BGPToolsCache, []string{providers.CacheLockName, "asns.csv", "table.jsonl"}},
		{"sources-cache-dir", f.Multi.SourcesCacheDir, []string{providers.CacheLockName}},
	} {
		if cache.path == "" {
			continue
		}
		dir, err := providers.ResolveCacheDir(cache.path)
		if err != nil {
			return nil, fmt.Errorf("%w: resolve --%s: %w", ErrInvalidStartup, cache.flag, err)
		}
		if dir == previous {
			continue
		}
		previous = dir
		if err = excludeCache(cache.flag, dir, paths, outputs); err != nil {
			return nil, err
		}
		reserved := make([]artifactFile, 0, len(cache.names))
		for _, name := range cache.names {
			reserved = append(reserved, artifactFile{nil, cache.flag, filepath.Join(dir, name)})
		}
		paths, err = resolveArtifacts(paths, reserved)
		if err != nil {
			return nil, err
		}
	}

	return paths, nil
}

func excludeCache(flagName, cache string, paths []artifactPath, outputs int) error {
	info, err := statOptional(os.Stat, cache)
	if err != nil {
		return fmt.Errorf("%w: inspect --%s: %w", ErrInvalidStartup, flagName, err)
	}
	for i, path := range paths {
		inside, checkErr := path.inCache(cache, info)
		if checkErr != nil {
			return fmt.Errorf("%w: inspect --%s: %w", ErrInvalidStartup, path.flag, checkErr)
		}
		ext := filepath.Ext(path.canonical)
		if inside && (i < outputs || path.canonical == cache ||
			strings.EqualFold(ext, ".blob") || strings.EqualFold(ext, ".ref")) {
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
	return f.verifyArtifact(manifest.DomainGoBGPV1, "", "")
}

func maxArtifactBytes(domain manifest.Domain) int64 {
	if domain == manifest.DomainOcservV1 {
		return 1 << 20
	}

	return ripe.MaxBodyBytes
}

func (f *ArtifactFlags) verifyArtifact(domain manifest.Domain, country, group string) error {
	k, err := f.LoadKey()
	if err != nil {
		return err
	}
	defer k.Zero()

	readManifest := artifactReader(f.VerifyManifest, maxManifestFileBytes)
	var feed []byte
	readFeed := func() ([]byte, error) {
		var readErr error
		feed, readErr = artifactReader(f.VerifyFeed, maxArtifactBytes(domain))()
		return feed, readErr
	}
	if err = k.VerifyPairForDomain(domain, readManifest, readFeed); err != nil {
		return fmt.Errorf("verify signed feed: %w", err)
	}

	var parsed *gobgp.FeedV2
	switch domain {
	case manifest.DomainOcservV1:
		return verifyOcserv(feed, country, group)
	case manifest.DomainGoBGPV2JSON:
		parsed, err = gobgp.ParseFeedV2JSON(feed)
	case manifest.DomainGoBGPV2NDJSON:
		parsed, err = gobgp.ParseFeedV2NDJSON(feed)
	default:
		return nil
	}
	if err != nil {
		return fmt.Errorf("verify feed content: %w", err)
	}
	if country != "" && parsed.Country != country {
		return fmt.Errorf("%w: feed country %q, expected %q", gobgp.ErrFeed, parsed.Country, country)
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
	checkPaths   func() error
	beforeRename func() error
	rename       func(*os.Root, string, string) error
	syncDir      func(*os.Root) error
	syncFile     func(*os.File) error
}

type pairFile struct {
	dir          *os.Root
	stagedInfo   os.FileInfo
	previousInfo os.FileInfo
	base         string
	staged       string
	previous     string
	digest       [sha256.Size]byte
}

func defaultPairOps() pairOps {
	return pairOps{rename: (*os.Root).Rename, syncDir: fsio.SyncParent, syncFile: (*os.File).Sync}
}

// WriteSignedOutput publishes the feed first and commits the pair with the manifest rename.
func (f *Flags) WriteSignedOutput(ctx context.Context, candidate string) error {
	return f.writeSignedOutput(ctx, candidate, defaultPairOps())
}

func (f *Flags) writeSignedOutput(ctx context.Context, candidate string, ops pairOps) error {
	domain, err := f.manifestDomain()
	if err != nil {
		return err
	}
	before, err := f.artifactPaths(nil, nil)
	if err != nil {
		return err
	}
	if f.ManifestOut == "" || f.ManifestOut == TargetOutputStdout {
		return fmt.Errorf("%w: expected a separate manifest path", ErrInvalidStartup)
	}
	if int64(len(candidate)) > maxArtifactBytes(domain) {
		return fmt.Errorf("%w: signed feed exceeds size limit", gobgp.ErrFeed)
	}
	k, err := f.LoadKey()
	if err != nil {
		return err
	}
	defer k.Zero()

	return ops.signAndPublish(ctx, f, before, domain, candidate, func(feed []byte) ([]byte, error) {
		return k.SignForDomain(domain, feed)
	})
}

func (ops pairOps) signAndPublish(
	ctx context.Context,
	f *Flags,
	before []artifactPath,
	domain manifest.Domain,
	candidate string,
	sign func([]byte) ([]byte, error),
) error {
	feed, err := formatTargetOutput(candidate)
	if err != nil {
		return err
	}
	if int64(len(feed)) > maxArtifactBytes(domain) {
		return fmt.Errorf("%w: signed feed exceeds size limit", gobgp.ErrFeed)
	}
	raw, err := sign(feed)
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}
	if err = ctx.Err(); err != nil {
		return fmt.Errorf("publish signed output: %w", err)
	}

	return ops.publishPair(ctx, f, before, feed, append(raw, '\n'))
}

func (ops pairOps) publishPair(
	ctx context.Context,
	f *Flags,
	before []artifactPath,
	data, signature []byte,
) error {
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
		err = ctx.Err()
	}
	if err == nil {
		checked := ops
		if f.Breaker.Enabled {
			checked.checkPaths = func() error { return f.checkPinnedPaths(feed.dir, signed.dir, before) }
		}
		err = checked.commitPair(ctx, &feed, &signed, ".georoute-prev-"+rand.Text())
	}
	err = errors.Join(err, fsio.RemoveStaged(signed.dir, signed.staged, signed.stagedInfo),
		fsio.RemoveStaged(root, feed.staged, feed.stagedInfo))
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

func (ops pairOps) stagePair(feed, signed *pairFile, data, signature []byte) error {
	feed.digest, signed.digest = sha256.Sum256(data), sha256.Sum256(signature)
	var err error
	feed.staged, feed.stagedInfo, err = fsio.StageFile(feed.dir, feed.base, data, ops.syncFile)
	if err != nil {
		return fmt.Errorf("stage feed: %w", err)
	}
	signed.staged, signed.stagedInfo, err = fsio.StageFile(signed.dir, signed.base, signature, ops.syncFile)
	if err != nil {
		return fmt.Errorf("stage manifest: %w", err)
	}

	return nil
}

func (file *pairFile) snapshot(name string) error {
	info, err := statOptional(file.dir.Lstat, file.base)
	if err != nil || info == nil {
		return err
	}
	if err = file.dir.Link(file.base, name); err != nil {
		return fmt.Errorf("snapshot %s: %w", file.base, err)
	}
	file.previous, file.previousInfo = name, info

	return nil
}

func (file *pairFile) discardSnapshot() error {
	if err := fsio.RemoveStaged(file.dir, file.previous, file.previousInfo); err != nil {
		return fmt.Errorf("discard snapshot of %s: %w", file.base, err)
	}

	return nil
}

func (file *pairFile) currentName() string {
	if file.staged == "" {
		return file.base
	}

	return file.staged
}

func (file *pairFile) checkIdentity() error {
	if err := fsio.CheckStaged(file.dir, file.currentName(), file.stagedInfo); err != nil {
		return fmt.Errorf("verify %s: %w", file.base, err)
	}

	return nil
}

func (file *pairFile) checkBytes() error {
	if err := fsio.CheckStagedBytes(file.dir, file.currentName(), file.stagedInfo, file.digest); err != nil {
		return fmt.Errorf("verify %s: %w", file.base, err)
	}

	return nil
}

func (ops pairOps) checkRename(ctx context.Context, feed, signed *pairFile) error {
	if ops.checkPaths != nil {
		if err := ops.checkPaths(); err != nil {
			return err
		}
	}
	if err := errors.Join(feed.checkBytes(), signed.checkBytes()); err != nil {
		return err
	}
	if ops.beforeRename != nil {
		if err := ops.beforeRename(); err != nil {
			return err
		}
	}

	if err := ctx.Err(); err != nil {
		return fmt.Errorf("cancel signed publication: %w", err)
	}

	return nil
}

func (ops pairOps) commitPair(ctx context.Context, feed, signed *pairFile, previous string) error {
	if err := errors.Join(feed.checkIdentity(), signed.checkIdentity()); err != nil {
		return err
	}
	// Retain both previous inodes until both published names have been verified.
	if err := feed.snapshot(previous); err != nil {
		return err
	}
	if err := signed.snapshot(previous + "-manifest"); err != nil {
		return errors.Join(err, feed.discardSnapshot())
	}
	if err := ops.checkRename(ctx, feed, signed); err != nil {
		return errors.Join(fmt.Errorf("before feed rename: %w", err), feed.discardSnapshot(), signed.discardSnapshot())
	}
	if err := ops.rename(feed.dir, feed.staged, feed.base); err != nil {
		return errors.Join(fmt.Errorf("publish feed: %w", err), feed.discardSnapshot(), signed.discardSnapshot())
	}
	feed.staged = ""
	if err := checkPublishedFeed(feed, signed); err != nil {
		return errors.Join(err, ops.restore(feed), signed.discardSnapshot())
	}
	if err := ops.checkRename(ctx, feed, signed); err != nil {
		return errors.Join(fmt.Errorf("before manifest rename: %w", err), ops.restore(feed), signed.discardSnapshot())
	}
	if err := ops.rename(signed.dir, signed.staged, signed.base); err != nil {
		return errors.Join(fmt.Errorf("publish manifest: %w", err), ops.restore(feed), signed.discardSnapshot())
	}
	signed.staged = ""
	if err := errors.Join(feed.checkIdentity(), signed.checkIdentity()); err != nil {
		return errors.Join(err, ops.restore(signed), ops.restore(feed))
	}

	syncErr := ops.syncDir(feed.dir)
	if signed.dir != feed.dir {
		syncErr = errors.Join(syncErr, ops.syncDir(signed.dir))
	}
	if err := errors.Join(feed.checkBytes(), signed.checkBytes()); err != nil {
		return errors.Join(syncErr, err, ops.restore(signed), ops.restore(feed))
	}

	return errors.Join(syncErr, feed.discardSnapshot(), signed.discardSnapshot())
}

func checkPublishedFeed(feed, signed *pairFile) error {
	if err := errors.Join(feed.checkIdentity(), signed.checkIdentity()); err != nil {
		return err
	}
	destination, err := statOptional(signed.dir.Stat, signed.base)
	if err != nil {
		return fmt.Errorf("stat manifest destination: %w", err)
	}
	if destination != nil && os.SameFile(feed.stagedInfo, destination) {
		return fmt.Errorf("%w: --manifest-out aliases the published feed", ErrInvalidStartup)
	}

	return nil
}

func (ops pairOps) restore(file *pairFile) error {
	var err error
	if file.previous == "" {
		err = file.dir.Remove(file.base)
	} else if err = fsio.CheckStaged(file.dir, file.previous, file.previousInfo); err == nil {
		// Leave the snapshot available for recovery if the restore fails.
		err = ops.rename(file.dir, file.previous, file.base)
	}
	if err != nil {
		return fmt.Errorf("%w: restore %s: %w", errFeedRollback, file.base, err)
	}
	if syncErr := ops.syncDir(file.dir); syncErr != nil {
		return fmt.Errorf("%w: %w", errFeedRollback, syncErr)
	}

	return nil
}

func (f *Flags) runDiff(ctx context.Context) error {
	var limit big.Rat
	if f.MaxDrop != "" {
		if !fractionPattern.MatchString(f.MaxDrop) {
			return fmt.Errorf("%w: expected num/den", gobgp.ErrFeed)
		}
		if _, ok := limit.SetString(f.MaxDrop); !ok || limit.Num().Cmp(limit.Denom()) > 0 {
			return fmt.Errorf("%w: invalid drop limit", gobgp.ErrFeed)
		}
	}
	prev, err := readDiff(f.DiffPrev)
	if err != nil {
		return fmt.Errorf("read diff-prev: %w", err)
	}
	next, err := readDiff(f.DiffNext)
	if err != nil {
		return fmt.Errorf("read diff-next: %w", err)
	}
	if (prev.groups == nil) != (next.groups == nil) {
		return fmt.Errorf("%w: mixed diff inputs", gobgp.ErrFeed)
	}
	d, err := cover.Diff(prev.prefixes, next.prefixes)
	if err != nil {
		return fmt.Errorf("diff covers: %w", err)
	}
	if prev.groups != nil {
		d.PolicyChurn = gobgp.PolicyChurn(prev.groups, next.groups)
	}
	data, err := d.CanonicalJSON()
	if err != nil {
		return fmt.Errorf("canonical diff json: %w", err)
	}
	if err := WriteTargetOutput(ctx, TargetOutputStdout, string(data), nil); err != nil {
		return err
	}
	if f.MaxDrop != "" && d.DropRatio.Cmp(&limit) > 0 {
		return fmt.Errorf("%w: drop ratio %s exceeds %s", gobgp.ErrFeed, d.DropRatio, &limit)
	}

	return nil
}

func formatTargetOutput(contents string) ([]byte, error) {
	if strings.TrimSuffix(contents, "\n") == "" || strings.HasSuffix(contents, "\n\n") {
		return nil, fmt.Errorf("%w: empty output or multiple trailing newlines", gobgp.ErrFeed)
	}
	if !strings.HasSuffix(contents, "\n") {
		contents += "\n"
	}

	return []byte(contents), nil
}

// WriteTargetOutput writes contents with a trailing newline to stdout ("-" or "") or atomically to path.
func WriteTargetOutput(ctx context.Context, path, contents string, syncFile func(*os.File) error) error {
	return writeTargetOutput(ctx, path, contents, syncFile, nil)
}

func writeTargetOutput(
	ctx context.Context,
	path, contents string,
	syncFile func(*os.File) error,
	beforeRename func() error,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("write target output: %w", err)
	}
	data, err := formatTargetOutput(contents)
	if err != nil {
		return err
	}
	if path == "" || path == TargetOutputStdout {
		if beforeRename != nil {
			if err := beforeRename(); err != nil {
				return fmt.Errorf("before stdout: %w", err)
			}
		}
		if _, err := os.Stdout.Write(data); err != nil {
			return fmt.Errorf("write stdout: %w", err)
		}

		return nil
	}
	check := ctx.Err
	if beforeRename != nil {
		check = func() error { return errors.Join(beforeRename(), ctx.Err()) }
	}
	if err := fsio.AtomicWriteChecked(path, data, check, syncFile); err != nil {
		return fmt.Errorf("write target output: %w", err)
	}

	return nil
}

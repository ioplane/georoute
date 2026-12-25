package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/ioplane/georoute/internal/manifest"
)

const (
	secretKeyFileMode    = 0o600
	maxManifestKeyBytes  = 65
	maxManifestFileBytes = 4096
)

type artifactFlags struct {
	manifestOut, keyFile, verifyManifest, verifyFeed string
	diffPrev, diffNext, maxDrop                      string
}

func (f *artifactFlags) registerArtifacts(fs *flag.FlagSet) {
	fs.StringVar(&f.manifestOut, "manifest-out", "", "signed GoBGP manifest path")
	fs.StringVar(&f.keyFile, "manifest-key-file", "", "0600 hex key file")
	fs.StringVar(&f.verifyManifest, "verify-manifest", "", "manifest to verify")
	fs.StringVar(&f.verifyFeed, "verify-feed", "", "JSON feed to authenticate")
	fs.StringVar(&f.diffPrev, "diff-prev", "", "previous CIDR list")
	fs.StringVar(&f.diffNext, "diff-next", "", "next CIDR list")
	fs.StringVar(&f.maxDrop, "max-drop-ratio", "", "maximum removed address fraction (num/den)")
}

func (f *cliFlags) artifacts(fs *flag.FlagSet) (bool, int) {
	var err error
	if fs.NArg() > 0 {
		err = fmt.Errorf("%w: unexpected positional arguments: %v", errFeed, fs.Args())
	}
	fs.Visit(func(opt *flag.Flag) {
		if err != nil {
			return
		}
		switch opt.Name {
		case "manifest-out", "manifest-key-file", "verify-manifest", "verify-feed",
			"diff-prev", "diff-next", "max-drop-ratio", "gobgp-family":
			if opt.Value.String() == "" {
				err = fmt.Errorf("%w: empty --%s", errFeed, opt.Name)
			}
		}
	})
	if err == nil {
		handled, runErr := f.processArtifacts()
		if runErr == nil {
			return handled, 0
		}
		err = runErr
	}
	_, _ = fmt.Fprintln(os.Stderr, err) // fail-silent-ok: exits with failure

	return true, 1
}

func (f *cliFlags) processArtifacts() (bool, error) {
	diff := f.diffPrev != "" || f.diffNext != "" || f.maxDrop != ""
	verify := f.verifyManifest != "" || f.verifyFeed != ""
	switch {
	case diff:
		return true, f.executeDiffArtifacts(verify)
	case verify:
		return true, f.executeVerifyArtifacts()
	case f.manifestOut != "":
		return f.validateManifestOutputFlags()
	case f.keyFile != "":
		return true, fmt.Errorf("%w: missing manifest operation", errFeed)
	default:
		return false, nil
	}
}

func (f *cliFlags) executeDiffArtifacts(verify bool) error {
	if verify || f.manifestOut != "" || f.keyFile != "" || f.diffPrev == "" || f.diffNext == "" {
		return fmt.Errorf("%w: expected only a pair of CIDR files and optional limit", errFeed)
	}

	return f.runDiff()
}

func (f *cliFlags) executeVerifyArtifacts() error {
	if f.manifestOut != "" || f.verifyManifest == "" || f.verifyFeed == "" {
		return fmt.Errorf("%w: expected manifest and feed", errFeed)
	}

	return f.verify()
}

func (f *cliFlags) validateManifestOutputFlags() (bool, error) {
	if f.target != targetGoBGPFeed || f.manifestOut == "-" {
		return true, fmt.Errorf("%w: expected a separate GoBGP manifest path", errFeed)
	}
	err := f.checkPaths()
	if err != nil {
		return true, err
	}

	return false, nil
}

func (f *cliFlags) checkPaths() error {
	seen := make(map[string]bool)
	for _, path := range []string{f.manifestOut, f.targetOutput, f.keyFile} {
		if path == "" || path == "-" {
			continue
		}
		dir, err := filepath.EvalSymlinks(filepath.Dir(path))
		if err != nil {
			return fmt.Errorf("resolve artifact directory: %w", err)
		}
		name, err := filepath.Abs(filepath.Join(dir, filepath.Base(path)))
		if err != nil {
			return fmt.Errorf("resolve artifact path: %w", err)
		}
		if seen[name] {
			return fmt.Errorf("%w: key, feed and manifest paths must differ", errFeed)
		}
		seen[name] = true
	}

	return nil
}

func readArtifact(path string, limit int64, secret bool) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open artifact: %w", err)
	}
	defer closeBestEffort(file)
	stat, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat artifact: %w", err)
	}
	if secret && stat.Mode() != secretKeyFileMode {
		return nil, fmt.Errorf("%w: expected regular 0600 key file", errFeed)
	}
	if !stat.Mode().IsRegular() || stat.Size() > limit {
		return nil, fmt.Errorf("%w: expected regular file up to %d bytes", errFeed, limit)
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		clear(raw)

		return nil, fmt.Errorf("read artifact: %w", err)
	}
	if int64(len(raw)) != stat.Size() {
		clear(raw)

		return nil, fmt.Errorf("%w: file size changed", errFeed)
	}

	return raw, nil
}

func (f *artifactFlags) key() (*manifest.Key, error) {
	var raw []byte
	if f.keyFile != "" {
		var err error
		raw, err = readArtifact(f.keyFile, maxManifestKeyBytes, true)
		if err != nil {
			return nil, err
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

func (f *artifactFlags) verify() error {
	k, err := f.key()
	if err != nil {
		return err
	}
	defer k.Zero()
	feed, err := readArtifact(f.verifyFeed, maxBodyBytes, false)
	if err != nil {
		return fmt.Errorf("read feed: %w", err)
	}
	raw, err := readArtifact(f.verifyManifest, maxManifestFileBytes, false)
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	err = k.Verify(feed, raw)
	if err != nil {
		return fmt.Errorf("verify: %w", err)
	}

	return nil
}

func (f *cliFlags) writeSigned(candidate string) error {
	if len(candidate) >= maxBodyBytes {
		return fmt.Errorf("%w: signed feed exceeds size limit", errFeed)
	}
	k, err := f.key()
	if err != nil {
		return err
	}
	defer k.Zero()
	raw, err := k.Sign([]byte(candidate))
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}
	err = writeTargetOutput(f.targetOutput, candidate)
	if err != nil {
		return err
	}

	return writeTargetOutput(f.manifestOut, string(raw))
}

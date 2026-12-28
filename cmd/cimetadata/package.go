package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	maxManualBytes   = 1 << 20
	maxDocumentBytes = 8 << 20
	maxBinaryBytes   = 128 << 20
	packageFileMode  = 0o644
)

var (
	errPackageInput = errors.New("invalid package input")
	buildMetadataRE = regexp.MustCompile(`^[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*$`)
)

type packageOptions struct {
	name, version, arch, binary, man, root, out string
}

func buildPackage(args []string, epoch string) error {
	var opts packageOptions
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	manual := args[0] == "build-manpage"
	if manual {
		fs.StringVar(&opts.man, "src", "docs/man/georoute.1", "roff source")
		fs.StringVar(&opts.out, "out", "dist/man/georoute.1.gz", "compressed manual")
	} else {
		fs.StringVar(&opts.name, "package", appName, "georoute or grctl")
		fs.StringVar(&opts.version, "version", "", "release version")
		fs.StringVar(&opts.arch, "arch", "", "amd64 or arm64")
		fs.StringVar(&opts.binary, "binary", "", "FreeBSD executable")
		fs.StringVar(&opts.man, "man", "", "compressed manual")
		fs.StringVar(&opts.root, "repo-root", ".", "repository root")
		fs.StringVar(&opts.out, "out", "", "FreeBSD package")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return fmt.Errorf("parse %s: %w", args[0], err)
	}
	if fs.NArg() != 0 || (!manual && (opts.root == "" || opts.name != appName && opts.name != "grctl")) {
		return errUsage
	}
	if err := checkPackagePath(opts.out); err != nil {
		return err
	}
	out, err := filepath.Abs(opts.out)
	if err != nil {
		return fmt.Errorf("resolve output: %w", err)
	}
	opts.out = out
	// gzip stores modification time as unsigned 32-bit Unix seconds.
	var seconds uint64
	if epoch != "" {
		n, err := strconv.ParseUint(epoch, decimalBase, 32)
		if err != nil {
			return fmt.Errorf("%w: %w", errSourceDateEpoch, err)
		}
		seconds = n
	}
	return opts.compress(manual, time.Unix(int64(seconds), 0).UTC())
}

func (opts packageOptions) compress(manual bool, stamp time.Time) error {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.ModTime = stamp
	var err error
	if manual {
		gz.Name = filepath.Base(opts.man)
		var src []byte
		src, err = opts.read(nil, opts.man, maxManualBytes)
		if err == nil {
			_, err = gz.Write(src)
		}
	} else {
		err = opts.writeFreeBSD(gz, stamp)
	}
	if err = errors.Join(err, gz.Close()); err != nil {
		return fmt.Errorf("compress package: %w", err)
	}
	root, err := openPackageDir(nil, filepath.Dir(opts.out), true)
	if err != nil {
		return err
	}
	return errors.Join(writeAtomicOutputAt(root, filepath.Base(opts.out), buf.Bytes(), packageFileMode), root.Close())
}

func writeAtomicOutputAt(root *os.Root, name string, data []byte, mode os.FileMode) error {
	stage := ".cimetadata-" + rand.Text()
	tmp, err := root.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL, outputFileMode)
	if err != nil {
		return fmt.Errorf("create temp for %s: %w", name, err)
	}
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err == nil {
		err = publishOutput(root, stage, name)
	}
	if err != nil {
		return fmt.Errorf("write %s: %w", name, errors.Join(err, root.Remove(stage)))
	}
	return nil
}

func checkOutput(root *os.Root, name string) error {
	info, err := root.Lstat(name)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect output: %w", err)
	}
	if err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("%w: expected regular output: %s", errPackageInput, name)
	}
	return nil
}

func publishOutput(root *os.Root, stage, name string) error {
	if err := checkOutput(root, name); err != nil {
		return err
	}
	if err := root.Rename(stage, name); err != nil {
		return fmt.Errorf("rename output: %w", err)
	}
	return nil
}

func checkPackagePath(path string) error {
	if path == "" || slices.Contains(strings.Split(path, "/"), "..") {
		return fmt.Errorf("%w: path %q", errPackageInput, path)
	}
	return nil
}

// Pin each directory before resolving the next component, including newly created parents.
func openPackageDir(repo *os.Root, path string, create bool) (*os.Root, error) {
	var root *os.Root
	var err error
	switch {
	case repo != nil:
		root, err = repo.OpenRoot(".")
	case filepath.IsAbs(path):
		root, err = os.OpenRoot("/")
	default:
		root, err = os.OpenRoot(".")
	}
	if err != nil {
		return nil, fmt.Errorf("open root for %s: %w", path, err)
	}
	for part := range strings.SplitSeq(path, "/") {
		if part == "" || part == "." {
			continue
		}
		child, openErr := packageChild(root, part, create)
		if err := errors.Join(openErr, root.Close()); err != nil {
			if child != nil {
				err = errors.Join(err, child.Close())
			}
			return nil, fmt.Errorf("open directory %s: %w", path, err)
		}
		root = child
	}
	return root, nil
}

func packageChild(root *os.Root, part string, create bool) (*os.Root, error) {
	info, err := root.Lstat(part)
	if create && errors.Is(err, os.ErrNotExist) {
		if mkErr := root.Mkdir(part, 0o750); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return nil, fmt.Errorf("mkdir %s: %w", part, mkErr)
		}
		info, err = root.Lstat(part)
	}
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", part, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w: expected directory: %s", errPackageInput, part)
	}
	child, err := root.OpenRoot(part)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", part, err)
	}
	opened, err := child.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		return nil, fmt.Errorf("directory changed: %s: %w", part, errors.Join(errPackageInput, err, child.Close()))
	}
	return child, nil
}

func (opts packageOptions) read(repo *os.Root, path string, limit int64) ([]byte, error) {
	if err := checkPackagePath(path); err != nil {
		return nil, err
	}
	full := path
	if repo != nil {
		full = filepath.Join(opts.root, path)
	}
	in, err := filepath.Abs(full)
	if err != nil {
		return nil, fmt.Errorf("resolve input: %w", err)
	}
	if in == opts.out {
		return nil, fmt.Errorf("%w: output would replace %s", errPackageInput, full)
	}
	root, err := openPackageDir(repo, filepath.Dir(path), false)
	if err != nil {
		return nil, err
	}
	data, err := readPackageFile(root, filepath.Base(path), limit)
	if err = errors.Join(err, root.Close()); err != nil {
		return nil, fmt.Errorf("read %s: %w", full, err)
	}
	return data, nil
}

func readPackageFile(root *os.Root, path string, limit int64) ([]byte, error) {
	// Root confines symlinks but permits targets inside the root. Reject those too.
	before, err := root.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", path, err)
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: expected regular file: %s", errPackageInput, path)
	}
	f, err := root.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	data, err := readPackageData(f, before, limit)
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, fmt.Errorf("read input: %w", err)
	}
	return data, nil
}

func readPackageData(f *os.File, before os.FileInfo, limit int64) ([]byte, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat: %w", err)
	}
	if !os.SameFile(before, info) || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return nil, fmt.Errorf("%w: expected unchanged nonempty regular file up to %d bytes", errPackageInput, limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, info.Size()+1))
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	if int64(len(data)) != info.Size() {
		return nil, fmt.Errorf("%w: size changed", errPackageInput)
	}
	return data, nil
}

func (opts packageOptions) manifest() (map[string]any, error) {
	version := strings.TrimPrefix(opts.version, "v")
	tag, metadata, hasMetadata := strings.Cut(version, "+")
	if (hasMetadata && !buildMetadataRE.MatchString(metadata)) || strings.TrimSpace(tag) != tag {
		return nil, errInvalidReleaseTag
	}
	if _, err := parseSemverTag("v" + tag); err != nil {
		return nil, err
	}
	// In freebsd/pkg libpkg/pkg_abi.c, pkg_abi_from_string matches STREQ(version, "*")
	// for FreeBSD:*:amd64 and FreeBSD:*:aarch64 across major releases.
	// The legacy arch values are freebsd:*:x86:64 and freebsd:*:aarch64:64.
	var abi, arch string
	switch opts.arch {
	case "amd64":
		abi, arch = "FreeBSD:*:amd64", "freebsd:*:x86:64"
	case "arm64":
		abi, arch = "FreeBSD:*:aarch64", "freebsd:*:aarch64:64"
	default:
		return nil, fmt.Errorf("%w: unsupported architecture %q", errPackageInput, opts.arch)
	}
	comment := "Country prefix feed aggregator and routing controller"
	desc := "Aggregate country prefixes for FRRouting, GoBGP, Cisco IOS XE and CIDR files."
	if opts.name == "grctl" {
		comment = "Operator CLI for the GeoRoute control plane"
		desc = "Control and inspect GeoRoute daemons over gRPC, UDS and HTTPS."
	}
	return map[string]any{
		"name": opts.name, "origin": "net/" + opts.name, "version": version,
		"comment":    comment,
		"maintainer": "Pavel Lavrukhin <46395539+dantte-lp@users.noreply.github.com>",
		"www":        "https://github.com/ioplane/georoute", "abi": abi, "arch": arch,
		"prefix": "/usr/local", "licenselogic": "single", "licenses": []string{"MIT"},
		"desc":       desc,
		"categories": []string{"net"},
	}, nil
}

type packageEntry struct {
	name string
	data []byte
	mode int64
}

func (opts packageOptions) writeFreeBSD(w io.Writer, stamp time.Time) error {
	manifest, err := opts.manifest()
	if err != nil {
		return err
	}
	if err = checkPackagePath(opts.root); err != nil {
		return err
	}
	repo, err := openPackageDir(nil, opts.root, false)
	if err != nil {
		return err
	}
	return errors.Join(opts.writePayload(w, stamp, repo, manifest), repo.Close())
}

func (opts packageOptions) writePayload(w io.Writer, stamp time.Time, repo *os.Root, manifest map[string]any) error {
	docs := "/usr/local/share/doc/" + opts.name + "/"
	sources := []struct {
		root        *os.Root
		name, path  string
		mode, limit int64
	}{
		{nil, "/usr/local/bin/" + opts.name, opts.binary, 0o755, maxBinaryBytes},
		{
			repo, "/usr/local/etc/georoute/georoute.env.example", "deploy/systemd/georoute.env.example",
			packageFileMode, maxDocumentBytes,
		},
		{repo, docs + "CHANGELOG.md", "CHANGELOG.md", packageFileMode, maxDocumentBytes},
		{repo, docs + "LICENSE", "LICENSE", packageFileMode, maxDocumentBytes},
		{repo, docs + "README.md", "README.md", packageFileMode, maxDocumentBytes},
		{repo, docs + "frr-snippet.conf", "deploy/examples/frr-snippet.conf", packageFileMode, maxDocumentBytes},
		{nil, "/usr/local/share/man/man1/" + opts.name + ".1.gz", opts.man, packageFileMode, maxDocumentBytes},
	}
	files := make(map[string]string, len(sources))
	var size int64
	payload := make([]packageEntry, 0, len(sources))
	for _, src := range sources {
		if src.root != nil && opts.name == "grctl" && strings.HasPrefix(src.path, "deploy/") {
			continue
		}
		data, readErr := opts.read(src.root, src.path, src.limit)
		if readErr != nil {
			return readErr
		}
		size += int64(len(data))
		// freebsd/pkg libpkg/pkg_checksum.c uses PKG_HASH_TYPE_SHA256_HEX = 1 for 1$<sha256>.
		files[src.name] = fmt.Sprintf("1$%x", sha256.Sum256(data))
		payload = append(payload, packageEntry{src.name, data, src.mode})
	}
	manifest["flatsize"] = size
	entries := make([]packageEntry, 0, len(payload)+2)
	for _, name := range []string{"+COMPACT_MANIFEST", "+MANIFEST"} {
		if name == "+MANIFEST" {
			manifest["files"] = files
		}
		data, marshalErr := json.Marshal(manifest)
		if marshalErr != nil {
			return fmt.Errorf("encode %s: %w", name, marshalErr)
		}
		entries = append(entries, packageEntry{name, data, packageFileMode})
	}
	return writePackageTar(w, stamp, append(entries, payload...))
}

func writePackageTar(w io.Writer, stamp time.Time, entries []packageEntry) error {
	tw := tar.NewWriter(w)
	for _, entry := range entries {
		header := tar.Header{
			Name: entry.name, Mode: entry.mode, Size: int64(len(entry.data)), ModTime: stamp,
			Uname: "root", Gname: "wheel", Format: tar.FormatPAX, Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(&header); err != nil {
			return fmt.Errorf("write header %s: %w", entry.name, errors.Join(err, tw.Close()))
		}
		if _, err := tw.Write(entry.data); err != nil {
			return fmt.Errorf("write %s: %w", entry.name, errors.Join(err, tw.Close()))
		}
	}
	if err := tw.Close(); err != nil {
		return fmt.Errorf("finish tar: %w", err)
	}
	return nil
}

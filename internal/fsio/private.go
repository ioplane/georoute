//go:build unix

package fsio

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// PrivateDir pins the state directory or its nearest existing ancestor until commit.
type PrivateDir struct {
	// BeforePublish rechecks the original ancestor before each new directory becomes visible.
	BeforePublish func() error
	// SyncParent persists each new directory entry before the parent is closed.
	SyncParent func(*os.Root) error
	root       *os.Root
	baselines  map[string]pinnedBaseline
	absent     map[string]struct{}
	path       string
	missing    string
}

type pinnedBaseline struct {
	info   os.FileInfo
	file   *os.File
	digest []byte
	opened bool // Open has handed the descriptor to a reader.
}

// OpenPrivateDir checks the handle against the identity recorded during path validation.
func OpenPrivateDir(path string, expected os.FileInfo, missing string) (*PrivateDir, error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, fmt.Errorf("open state directory: %w", err)
	}
	d := &PrivateDir{
		root:       root,
		path:       path,
		missing:    missing,
		SyncParent: SyncParent,
		baselines:  make(map[string]pinnedBaseline),
		absent:     make(map[string]struct{}),
	}
	info, err := d.verify()
	if err != nil {
		return nil, errors.Join(err, root.Close())
	}
	if !os.SameFile(info, expected) {
		return nil, errors.Join(fmt.Errorf("%w: state directory changed: %s", ErrArtifact, path), root.Close())
	}

	return d, nil
}

// Close releases the pinned baselines and directory.
func (d *PrivateDir) Close() error {
	var err error
	for _, pin := range d.baselines {
		err = errors.Join(err, pin.file.Close())
	}
	if err = errors.Join(err, d.root.Close()); err != nil {
		return fmt.Errorf("close state directory: %w", err)
	}

	return nil
}

func (d *PrivateDir) verify() (os.FileInfo, error) {
	dir, err := d.root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("open pinned state directory: %w", err)
	}
	defer CloseQuietly(dir)
	info, err := dir.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat pinned state directory: %w", err)
	}
	// Root.Name retains the temporary name after a successful seed rename.
	current, err := os.Lstat(d.path)
	if err != nil {
		return nil, fmt.Errorf("inspect state directory: %w", err)
	}
	if !info.IsDir() || !os.SameFile(info, current) {
		return nil, fmt.Errorf("%w: state directory changed: %s", ErrArtifact, d.path)
	}
	if d.missing != "" {
		first, _, _ := strings.Cut(d.missing, "/")
		if _, err = d.root.Lstat(first); !errors.Is(err, os.ErrNotExist) {
			return nil, errors.Join(fmt.Errorf("%w: state path changed: %s", ErrArtifact, first), err)
		}

		return info, nil
	}
	if err = checkPrivateMode(info, d.path); err != nil {
		return nil, err
	}

	return info, nil
}

func checkPrivateMode(info os.FileInfo, path string) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() || info.Mode() != os.ModeDir|privateDirMode {
		return fmt.Errorf("%w: expected owned 0700 directory at %s", ErrArtifact, path)
	}

	return nil
}

// Read keeps the baseline pinned through Open until replacement or Close.
func (d *PrivateDir) Read(name string, limit int64) ([]byte, error) {
	file, err := d.Open(name, limit)
	if err != nil {
		return nil, err
	}
	return readRegularBounded(file, limit, true)
}

// Open pins a bounded regular 0600 baseline without following links. PrivateDir owns the file.
func (d *PrivateDir) Open(name string, limit int64) (*os.File, error) {
	if !filepath.IsLocal(name) || filepath.Base(name) != name {
		return nil, fmt.Errorf("%w: invalid state file name", ErrArtifact)
	}
	if d.missing != "" {
		return nil, fmt.Errorf("missing state directory: %w", os.ErrNotExist)
	}
	if pin, ok := d.baselines[name]; ok {
		if pin.opened {
			return nil, fmt.Errorf("%w: baseline already open: %s", ErrArtifact, name)
		}
		if pin.info.Size() > limit {
			return nil, fmt.Errorf("%w: invalid baseline size", ErrArtifact)
		}
		if err := d.checkBaseline(name, pin); err != nil {
			return nil, err
		}
		pin.opened = true
		d.baselines[name] = pin

		return pin.file, nil
	}
	file, err := d.openStateFile(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			d.absent[name] = struct{}{}
		}

		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("stat baseline: %w", err), file.Close())
	}
	if info.Mode() != SecretFileMode || info.Size() > limit {
		return nil, errors.Join(fmt.Errorf("%w: invalid baseline mode or size", ErrArtifact), file.Close())
	}
	digest, err := fileDigest(file, info.Size())
	DropPages(file)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("hash baseline %s: %w", name, err), file.Close())
	}
	// Keep the descriptor open so unlink cannot free the inode for reuse.
	d.baselines[name] = pinnedBaseline{info: info, file: file, digest: digest, opened: true}

	return file, nil
}

func (d *PrivateDir) openStateFile(name string) (*os.File, error) {
	dir, err := d.root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("open pinned state directory: %w", err)
	}
	defer CloseQuietly(dir)
	const flags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	fd, err := unix.Openat(int(dir.Fd()), name, flags, 0)
	if err != nil {
		return nil, fmt.Errorf("open state file: %w", err)
	}

	return os.NewFile(uintptr(fd), name), nil
}

// Check verifies the state directory and all baselines read or published in this batch.
func (d *PrivateDir) Check() error {
	if _, err := d.verify(); err != nil {
		return err
	}
	for name := range d.absent {
		if _, err := d.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(fmt.Errorf("%w: expected missing baseline: %s", ErrArtifact, name), err)
		}
	}
	for name, pin := range d.baselines {
		if err := d.checkBaseline(name, pin); err != nil {
			return err
		}
	}

	return nil
}

func (d *PrivateDir) checkBaseline(name string, pin pinnedBaseline) error {
	entry, err := d.root.Lstat(name)
	if err != nil {
		return fmt.Errorf("%w: inspect baseline %s: %w", ErrArtifact, name, err)
	}
	if entry.Mode() != SecretFileMode || !os.SameFile(entry, pin.info) {
		return fmt.Errorf("%w: baseline changed: %s", ErrArtifact, name)
	}
	if err = pin.checkBytes(); err != nil {
		return fmt.Errorf("check baseline %s: %w", name, err)
	}

	return nil
}

func (pin pinnedBaseline) checkBytes() error {
	info, err := pin.file.Stat()
	if err != nil {
		return fmt.Errorf("stat pinned baseline: %w", err)
	}
	if !os.SameFile(info, pin.info) || info.Mode() != SecretFileMode || info.Size() != pin.info.Size() {
		return fmt.Errorf("%w: baseline identity, mode or size changed", ErrArtifact)
	}
	digest, err := fileDigest(pin.file, pin.info.Size())
	DropPages(pin.file)
	if err != nil {
		return err
	}
	if !bytes.Equal(digest, pin.digest) {
		return fmt.Errorf("%w: baseline contents changed", ErrArtifact)
	}

	return nil
}

// Prepare pins each missing directory before publication. A non-nil identity on error
// means the final rename succeeded but a subsequent sync, check or close failed.
func (d *PrivateDir) Prepare() (os.FileInfo, error) {
	info, err := d.verify()
	if err != nil {
		return nil, err
	}
	for d.missing != "" {
		name, rest, _ := strings.Cut(d.missing, "/")
		info, err = d.publishSeed(name, rest)
		if err != nil && rest != "" {
			return nil, err
		}
		if err != nil {
			return info, err
		}
	}

	return info, nil
}

func (d *PrivateDir) publishSeed(name, rest string) (os.FileInfo, error) {
	parent := d.root
	tmp := ".georoute-state-seed-" + rand.Text()
	if err := parent.Mkdir(tmp, privateDirMode); err != nil {
		return nil, fmt.Errorf("create temporary state directory: %w", err)
	}
	child, err := parent.OpenRoot(tmp)
	if err != nil {
		return nil, fmt.Errorf("pin temporary state directory: %w", err)
	}
	info, err := inspectSeed(child, d.BeforePublish)
	if err == nil {
		if err = checkEntryIdentity(parent, tmp, info); err != nil {
			return nil, errors.Join(err, child.Close())
		}
		err = renameSeed(parent, tmp, name)
	}
	if err != nil {
		return nil, errors.Join(err, RemovePinnedDir(parent, child, tmp), child.Close())
	}
	d.root, d.path, d.missing = child, filepath.Join(d.path, name), rest
	err = d.SyncParent(parent)

	return info, errors.Join(err, checkEntryIdentity(parent, name, info), parent.Close())
}

// SyncSeedParents persists the original missing path, including entries published by earlier attempts.
func SyncSeedParents(path string, expected os.FileInfo, tail string, syncParent func(*os.Root) error) error {
	for {
		parent, err := os.OpenRoot(path)
		if err != nil {
			return fmt.Errorf("open seed parent %s: %w", path, err)
		}
		name, rest, _ := strings.Cut(tail, "/")
		child, err := syncSeedEntry(parent, expected, name, syncParent)
		if err = errors.Join(err, parent.Close()); err != nil {
			return fmt.Errorf("sync seed parent %s: %w", path, err)
		}
		if rest == "" {
			return nil
		}
		path, expected, tail = filepath.Join(path, name), child, rest
	}
}

func syncSeedEntry(
	parent *os.Root,
	expected os.FileInfo,
	name string,
	syncParent func(*os.Root) error,
) (os.FileInfo, error) {
	if err := checkEntryIdentity(parent, ".", expected); err != nil {
		return nil, err
	}
	child, err := parent.Lstat(name)
	if err != nil {
		return nil, fmt.Errorf("inspect seed entry %s: %w", name, err)
	}
	if !child.IsDir() {
		return nil, fmt.Errorf("%w: expected seed directory %s", ErrArtifact, name)
	}
	if err = syncParent(parent); err != nil {
		return nil, err
	}

	return child, checkEntryIdentity(parent, name, child)
}

// RemovePinnedDir removes only the empty directory identified by the pinned child.
func RemovePinnedDir(parent, child *os.Root, tmp string) error {
	info, err := child.Stat(".")
	if err != nil {
		return fmt.Errorf("stat temporary directory before cleanup: %w", err)
	}
	dir, err := parent.Open(".")
	if err != nil {
		return fmt.Errorf("open state parent for cleanup: %w", err)
	}
	defer CloseQuietly(dir)
	// POSIX unlinkat(2) cannot match an inode. Recheck immediately before removal.
	// AT_REMOVEDIR rejects files and nonempty directories, but an empty directory can still race us.
	if err = checkEntryIdentity(parent, tmp, info); err != nil {
		return err
	}
	if err = unix.Unlinkat(int(dir.Fd()), tmp, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove temporary file %s: %w", tmp, err)
	}

	return nil
}

func inspectSeed(root *os.Root, beforePublish func() error) (os.FileInfo, error) {
	if beforePublish != nil {
		if err := beforePublish(); err != nil {
			return nil, fmt.Errorf("before state publication: %w", err)
		}
	}
	dir, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("open temporary state directory: %w", err)
	}
	info, err := dir.Stat()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("stat temporary state directory: %w", err), dir.Close())
	}
	if err = checkPrivateMode(info, root.Name()); err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	entries, err := dir.ReadDir(1)
	if len(entries) != 0 || !errors.Is(err, io.EOF) {
		return nil, errors.Join(fmt.Errorf("%w: expected empty state directory", ErrArtifact), err, dir.Close())
	}
	if err = dir.Close(); err != nil {
		return nil, fmt.Errorf("close temporary state directory: %w", err)
	}

	return info, nil
}

// Write publishes one baseline in the pinned directory. Use createOnly if evaluation found no baseline.
func (d *PrivateDir) Write(
	ctx context.Context,
	name string,
	data []byte,
	createOnly bool,
	syncParent func(*os.Root) error,
) error {
	write := func(dst io.Writer) error {
		if _, err := dst.Write(data); err != nil {
			return fmt.Errorf("write baseline: %w", err)
		}

		return nil
	}

	return d.WriteStream(ctx, name, write, createOnly, syncParent)
}

// BaselineWriter bounds dirty pages while writing a baseline or its spill file.
type BaselineWriter struct {
	File    *os.File
	size    int64
	pending int
}

// Write counts the bytes written and flushes each completed window.
func (w *BaselineWriter) Write(p []byte) (int, error) {
	const window = 1 << 20
	n, err := w.File.Write(p)
	if err != nil {
		return n, fmt.Errorf("write baseline window: %w", err)
	}
	w.size += int64(n)
	w.pending += n
	if w.pending >= window {
		if err = w.File.Sync(); err != nil {
			return n, fmt.Errorf("sync baseline window: %w", err)
		}
		DropPages(w.File)
		w.pending = 0
	}

	return n, nil
}

// WriteStream publishes a streamed baseline with the same seed and sync rules as Write.
func (d *PrivateDir) WriteStream(
	ctx context.Context,
	name string,
	write func(io.Writer) error,
	createOnly bool,
	syncParent func(*os.Root) error,
) error {
	if d.missing != "" || !filepath.IsLocal(name) || filepath.Base(name) != name {
		return fmt.Errorf("%w: invalid state destination", ErrArtifact)
	}
	if _, err := d.verify(); err != nil {
		return err
	}

	digest := sha256.New()
	var dst BaselineWriter
	stage := func(tmp *os.File) error {
		dst.File = tmp

		return write(io.MultiWriter(&dst, digest))
	}
	check := func() error { return errors.Join(ctx.Err(), d.Check()) }
	staged, err := atomicWriteAt(check, d.root, name, stage, SecretFileMode, createOnly,
		(*os.File).Chown, (*os.File).Sync, syncParent)
	if err != nil {
		return err
	}
	if staged.Mode() != SecretFileMode || staged.Size() != dst.size {
		return fmt.Errorf("%w: staged baseline mode or size changed: %s", ErrArtifact, name)
	}
	file, err := d.openStateFile(name)
	if err != nil {
		return fmt.Errorf("%w: reopen published baseline %s: %w", ErrArtifact, name, err)
	}
	// Check the reopened file against the staged identity and the original stream, even on later writes.
	previous := d.baselines[name].file
	d.baselines[name] = pinnedBaseline{info: staged, file: file, digest: digest.Sum(nil)}
	delete(d.absent, name)
	if previous != nil {
		if err = previous.Close(); err != nil {
			return fmt.Errorf("close previous baseline %s: %w", name, err)
		}
	}

	return d.Check()
}

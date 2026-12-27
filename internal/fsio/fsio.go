// Package fsio provides fail-closed atomic file replacement, O_NOFOLLOW
// bounded file/secret readers, and exclusive flock coordination.
package fsio

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// DefaultConfigMode is the default mode for newly created config/cache files.
	DefaultConfigMode = os.FileMode(0o640)
	// SecretFileMode is the mandatory permission mask for secret key files.
	SecretFileMode = os.FileMode(0o600)
	// DefaultDirMode is the default mode for newly created state directories.
	DefaultDirMode   = os.FileMode(0o750)
	lockFileMode     = 0o644
	lockPollInterval = 50 * time.Millisecond
	directoryFlags   = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
)

var (
	// ErrLocked indicates another georoute instance already holds the flock.
	ErrLocked = errors.New("another georoute run holds the lock")
	// ErrArtifact indicates a non-regular, oversized, or non-0600 file.
	ErrArtifact = errors.New("invalid file artifact")
	// ErrPreserveOwner indicates failure to read or restore the target UID and GID.
	ErrPreserveOwner = errors.New("cannot preserve file ownership")
)

// AtomicWrite writes data to a temporary sibling file, preserves existing file
// permissions and ownership (or uses DefaultConfigMode), fsyncs, and renames
// atomically over path.
func AtomicWrite(path string, data []byte) error {
	return AtomicWriteMode(path, data, DefaultConfigMode)
}

// AtomicWriteMode atomically writes data with an explicit defaultMode when path
// does not yet exist.
func AtomicWriteMode(path string, data []byte, defaultMode os.FileMode) error {
	return atomicWriteInternal(path, data, defaultMode, (*os.File).Chown)
}

func atomicWriteInternal(
	path string,
	data []byte,
	defaultMode os.FileMode,
	chown func(*os.File, int, int) error,
) error {
	return atomicStream(path, writeBytes(data), defaultMode, chown, nil)
}

func writeBytes(data []byte) func(*os.File) error {
	return func(tmp *os.File) error {
		if _, err := tmp.Write(data); err != nil {
			return fmt.Errorf("write tmp: %w", err)
		}

		return nil
	}
}

// AtomicStream checks both the directory and the staged file before publication.
func AtomicStream(ctx context.Context, path string, write func(*os.File) error) error {
	return atomicStream(path, write, DefaultConfigMode, (*os.File).Chown, ctx.Err)
}

func atomicStream(
	path string,
	write func(*os.File) error,
	defaultMode os.FileMode,
	chown func(*os.File, int, int) error,
	beforeRename func() error,
) error {
	root, base, err := OpenParent(path)
	if err != nil {
		return err
	}
	tmpName, info, err := stageFile(root, base, write, defaultMode, chown, (*os.File).Sync)
	if err != nil {
		return errors.Join(err, root.Close())
	}
	if beforeRename != nil {
		err = beforeRename()
	}
	if err == nil {
		_, err = PinnedParent(root, root.Name())
	}
	if err == nil {
		if checkErr := CheckStaged(root, tmpName, info); checkErr != nil {
			return errors.Join(checkErr, root.Close())
		}
		err = root.Rename(tmpName, base)
	}
	if err != nil {
		return errors.Join(fmt.Errorf("publish file: %w", err), RemoveStaged(root, tmpName, info), root.Close())
	}

	return errors.Join(CheckStaged(root, base, info), root.Close())
}

// CheckStaged verifies that name still identifies the original regular file.
func CheckStaged(root *os.Root, name string, info os.FileInfo) error {
	current, err := root.Lstat(name)
	if err != nil {
		return fmt.Errorf("inspect staged file %s: %w", name, err)
	}
	if !current.Mode().IsRegular() || !os.SameFile(info, current) {
		return fmt.Errorf("%w: staged file changed: %s", ErrArtifact, name)
	}

	return nil
}

// RemoveStaged removes only the regular file originally opened in root.
func RemoveStaged(root *os.Root, name string, info os.FileInfo) error {
	if err := CheckStaged(root, name, info); err != nil {
		return err
	}

	return RemoveTemp(root.Remove, name)
}

// CheckStagedDir verifies that root is still a direct child of parent.
func CheckStagedDir(parent, root *os.Root) error {
	pinned, err := root.Stat(".")
	if err != nil {
		return fmt.Errorf("stat staging directory: %w", err)
	}
	current, err := parent.Lstat(filepath.Base(root.Name()))
	if err != nil {
		return fmt.Errorf("inspect staging directory: %w", err)
	}
	if !current.IsDir() || !os.SameFile(pinned, current) {
		return fmt.Errorf("%w: staging directory replaced", ErrArtifact)
	}

	return nil
}

// RemoveStagedDir removes only the empty directory pinned by root.
func RemoveStagedDir(root *os.Root) error {
	parent, name, err := OpenParent(root.Name())
	if err != nil {
		return err
	}
	if err = CheckStagedDir(parent, root); err == nil {
		err = RemoveTemp(parent.Remove, name)
	}

	return errors.Join(err, parent.Close())
}

// PinnedParent returns the directory identity only if path still resolves to root.
func PinnedParent(root *os.Root, path string) (os.FileInfo, error) {
	pinned, err := root.Stat(".")
	if err != nil {
		return nil, fmt.Errorf("stat pinned directory %s: %w", path, err)
	}
	current, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat directory %s: %w", path, err)
	}
	if !os.SameFile(pinned, current) {
		return nil, fmt.Errorf("%w: directory changed: %s", ErrArtifact, path)
	}

	return pinned, nil
}

// OpenParent pins the destination directory and returns the final component separately.
func OpenParent(path string) (*os.Root, string, error) {
	dir, base, err := SplitParent(path)
	if err != nil {
		return nil, "", err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, "", fmt.Errorf("%w: open parent of %s: %w", ErrPreserveOwner, path, err)
	}

	return root, base, nil
}

// OpenDirectoryNoFollow walks the original components, including those before "..".
// If create is true, it creates missing directories relative to their pinned parents.
func OpenDirectoryNoFollow(path string, create bool) (*os.File, error) {
	base := "."
	if filepath.IsAbs(path) {
		base = "/"
	}
	dir, err := os.OpenFile(base, directoryFlags, 0)
	if err != nil {
		return nil, fmt.Errorf("open directory root: %w", err)
	}
	for part := range strings.SplitSeq(path, "/") {
		if part == "" || part == "." {
			continue
		}
		child, openErr := openChild(dir, part, create)
		CloseQuietly(dir)
		if openErr != nil {
			return nil, openErr
		}
		dir = child
	}

	return dir, nil
}

func openChild(dir *os.File, part string, create bool) (*os.File, error) {
	parent := int(dir.Fd())
	fd, err := unix.Openat(parent, part, directoryFlags, 0)
	if create && errors.Is(err, os.ErrNotExist) {
		if mkErr := unix.Mkdirat(parent, part, uint32(DefaultDirMode)); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return nil, fmt.Errorf("create child directory: %w", mkErr)
		}
		fd, err = unix.Openat(parent, part, directoryFlags, 0)
	}
	if err != nil {
		return nil, fmt.Errorf("open child directory: %w", err)
	}

	return os.NewFile(uintptr(fd), "directory"), nil
}

// CanonicalPath resolves existing ancestors before appending missing components.
func CanonicalPath(path string) (string, error) {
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

// SplitParent validates the final component without resolving the parent.
func SplitParent(path string) (string, string, error) {
	// Preserve ".." after symlinks until the kernel resolves the parent.
	dir, base := filepath.Split(path)
	if base == "" || base == "." || base == ".." {
		return "", "", fmt.Errorf("%w: expected a file name at %s", ErrArtifact, path)
	}
	if dir == "" {
		dir = "."
	}

	return dir, base, nil
}

// StageFile prepares a synced sibling with AtomicWrite's metadata policy.
// The caller must rename or remove the returned name relative to root.
func StageFile(root *os.Root, base string, data []byte, syncFile func(*os.File) error) (string, error) {
	name, _, err := stageFile(root, base, writeBytes(data), DefaultConfigMode, (*os.File).Chown, syncFile)

	return name, err
}

func stageFile(
	root *os.Root,
	base string,
	write func(*os.File) error,
	defaultMode os.FileMode,
	chown func(*os.File, int, int) error,
	syncFile func(*os.File) error,
) (string, os.FileInfo, error) {
	name := ".georoute-tmp-" + rand.Text()
	tmp, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, SecretFileMode)
	if err != nil {
		return "", nil, fmt.Errorf("create temp: %w", err)
	}
	info, err := tmp.Stat()
	if err != nil {
		return "", nil, errors.Join(fmt.Errorf("stat temp: %w", err), tmp.Close())
	}
	writeErr := write(tmp)
	if writeErr == nil {
		writeErr = finishStaged(tmp, root, base, defaultMode, chown, syncFile)
	}
	if err = errors.Join(writeErr, tmp.Close()); err != nil {
		return "", nil, errors.Join(err, RemoveStaged(root, name, info))
	}

	return name, info, nil
}

func finishStaged(
	tmp *os.File,
	root *os.Root,
	base string,
	defaultMode os.FileMode,
	chown func(*os.File, int, int) error,
	syncFile func(*os.File) error,
) error {
	mode, owner, err := detectExistingFileMeta(root, base, defaultMode)
	if err != nil {
		return err
	}
	if err = tmp.Chmod(mode); err != nil {
		return fmt.Errorf("chmod tmp: %w", err)
	}
	if owner != nil {
		if err = chown(tmp, int(owner.Uid), int(owner.Gid)); err != nil {
			return fmt.Errorf("%w: chown %s: %w", ErrPreserveOwner, tmp.Name(), err)
		}
	}
	if err = syncFile(tmp); err != nil {
		return fmt.Errorf("sync tmp: %w", err)
	}

	return nil
}

// SyncParent persists directory entries after publication or rollback.
func SyncParent(root *os.Root) error {
	dir, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("open pinned directory %s: %w", root.Name(), err)
	}
	if err = errors.Join(dir.Sync(), dir.Close()); err != nil {
		return fmt.Errorf("sync directory %s: %w", root.Name(), err)
	}

	return nil
}

func detectExistingFileMeta(root *os.Root, base string, fallback os.FileMode) (os.FileMode, *syscall.Stat_t, error) {
	info, err := root.Lstat(base)
	if errors.Is(err, os.ErrNotExist) {
		return fallback, nil, nil
	}
	if err != nil {
		return 0, nil, fmt.Errorf("%w: lstat %s: %w", ErrPreserveOwner, base, err)
	}
	if !info.Mode().IsRegular() {
		return 0, nil, fmt.Errorf("%w: expected regular file at %s", ErrArtifact, base)
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, nil, fmt.Errorf("%w: stat %s", ErrPreserveOwner, base)
	}

	return info.Mode().Perm(), owner, nil
}

// ReadRegularBounded opens path with O_NOFOLLOW | O_NONBLOCK, verifies it is a
// regular file <= limit bytes (and exact 0600 mode when secret is true), and
// returns its bytes, clearing partial buffers on read errors.
func ReadRegularBounded(path string, limit int64, secret bool) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open artifact: %w", err)
	}
	defer CloseQuietly(file)

	stat, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat artifact: %w", err)
	}
	if secret && stat.Mode() != SecretFileMode {
		return nil, fmt.Errorf("%w: expected regular 0600 key file", ErrArtifact)
	}
	if !stat.Mode().IsRegular() || stat.Size() > limit {
		return nil, fmt.Errorf("%w: expected regular file up to %d bytes", ErrArtifact, limit)
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		clear(raw)

		return nil, fmt.Errorf("read artifact: %w", err)
	}
	if int64(len(raw)) != stat.Size() {
		clear(raw)

		return nil, fmt.Errorf("%w: file size changed", ErrArtifact)
	}

	return raw, nil
}

// AcquireLock takes a non-blocking exclusive flock (LOCK_EX | LOCK_NB) on path.
func AcquireLock(path string) (*os.File, error) {
	//nolint:gosec // G302,G304: operator-configured lock file path; flock requires open descriptor.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, lockFileMode)
	if err != nil {
		return nil, fmt.Errorf("open lock %s: %w", path, err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		CloseQuietly(f)
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fmt.Errorf("%w: %s", ErrLocked, path)
		}

		return nil, fmt.Errorf("flock: %w", err)
	}

	return f, nil
}

// AcquireLockWait acquires an exclusive flock on path, polling until ctx is
// cancelled so multi-country instances sharing frr.conf serialize cleanly.
func AcquireLockWait(ctx context.Context, path string) (*os.File, error) {
	//nolint:gosec // G302,G304: shared FRR lock file alongside frr.conf.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, lockFileMode)
	if err != nil {
		return nil, fmt.Errorf("open lock %s: %w", path, err)
	}
	if err := LockWait(ctx, f); err != nil {
		CloseQuietly(f)

		return nil, err
	}

	return f, nil
}

// LockWait takes an exclusive lock on a caller-owned descriptor.
func LockWait(ctx context.Context, f *os.File) error {
	timer := time.NewTimer(lockPollInterval)
	defer timer.Stop()

	for {
		flockErr := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if flockErr == nil {
			return nil
		}
		if !errors.Is(flockErr, unix.EWOULDBLOCK) {
			return fmt.Errorf("flock %s: %w", f.Name(), flockErr)
		}
		timer.Reset(lockPollInterval)
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait lock %s: %w", f.Name(), ctx.Err())
		case <-timer.C:
		}
	}
}

// HashSHA256Hex returns the lowercase hexadecimal SHA-256 digest of s.
func HashSHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))

	return hex.EncodeToString(sum[:])
}

// CloseQuietly closes c on best-effort cleanup paths.
func CloseQuietly(c io.Closer) {
	if c != nil {
		if err := c.Close(); err != nil {
			return // fail-silent-ok: best-effort cleanup of read-only or already-failed descriptor
		}
	}
}

// RemoveTemp removes an unpublished file or snapshot if it still exists.
func RemoveTemp(remove func(string) error, name string) error {
	if name == "" {
		return nil
	}
	if err := remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove temporary file %s: %w", name, err)
	}

	return nil
}

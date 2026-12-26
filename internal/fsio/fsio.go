// Package fsio provides fail-closed atomic file replacement, O_NOFOLLOW
// bounded file/secret readers, and exclusive flock coordination.
package fsio

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
	mode, owner, err := detectExistingFileMeta(path, defaultMode)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		CloseQuietly(tmp)
		RemoveQuietly(tmpName)
	}

	if _, err := tmp.Write(data); err != nil {
		cleanup()

		return fmt.Errorf("write tmp: %w", err)
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanup()

		return fmt.Errorf("chmod tmp: %w", err)
	}
	if owner != nil {
		if chownErr := chown(tmp, int(owner.Uid), int(owner.Gid)); chownErr != nil {
			cleanup()

			return fmt.Errorf("%w: chown %s: %w", ErrPreserveOwner, path, chownErr)
		}
	}
	if err := tmp.Sync(); err != nil {
		cleanup()

		return fmt.Errorf("sync tmp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		RemoveQuietly(tmpName)

		return fmt.Errorf("close tmp: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		RemoveQuietly(tmpName)

		return fmt.Errorf("rename: %w", err)
	}

	return nil
}

func detectExistingFileMeta(path string, fallback os.FileMode) (os.FileMode, *unix.Stat_t, error) {
	var stat unix.Stat_t
	err := unix.Lstat(path, &stat)
	if errors.Is(err, os.ErrNotExist) {
		return fallback, nil, nil
	}
	if err != nil {
		return 0, nil, fmt.Errorf("%w: lstat %s: %w", ErrPreserveOwner, path, err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		return 0, nil, fmt.Errorf("%w: expected regular file at %s", ErrArtifact, path)
	}

	return os.FileMode(stat.Mode).Perm(), &stat, nil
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
	timer := time.NewTimer(lockPollInterval)
	defer timer.Stop()

	for {
		flockErr := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if flockErr == nil {
			return f, nil
		}
		if !errors.Is(flockErr, unix.EWOULDBLOCK) {
			CloseQuietly(f)

			return nil, fmt.Errorf("flock %s: %w", path, flockErr)
		}
		timer.Reset(lockPollInterval)
		select {
		case <-ctx.Done():
			CloseQuietly(f)

			return nil, fmt.Errorf("wait lock %s: %w", path, ctx.Err())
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

// RemoveQuietly removes path on best-effort temp cleanup paths.
func RemoveQuietly(path string) {
	if path != "" {
		if err := os.Remove(path); err != nil {
			return // fail-silent-ok: best-effort temp file cleanup on error or post-rename path
		}
	}
}

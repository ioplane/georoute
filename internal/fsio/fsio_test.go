package fsio

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestAtomicStreamPreservesModeChangedDuringWrite(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "feed")
	if err := os.WriteFile(path, []byte("old"), SecretFileMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	err := AtomicStream(t.Context(), path, func(tmp *os.File) error {
		if _, writeErr := tmp.WriteString("new"); writeErr != nil {
			return writeErr
		}

		return os.Chmod(path, SecretFileMode)
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, readErr := ReadRegularBounded(path, 3, true); readErr != nil || string(got) != "new" {
		t.Fatalf("expected replacement with mode 0600, got %q, %v", got, readErr)
	}
}

func TestAtomicStreamRejectsReplacedSibling(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "feed")
	if err := os.WriteFile(path, []byte("old"), SecretFileMode); err != nil {
		t.Fatal(err)
	}
	var staged string
	err := AtomicStream(t.Context(), path, func(tmp *os.File) error {
		if _, writeErr := tmp.WriteString("candidate"); writeErr != nil {
			return writeErr
		}
		staged = filepath.Join(dir, filepath.Base(tmp.Name()))
		if removeErr := os.Remove(staged); removeErr != nil {
			return removeErr
		}

		return os.WriteFile(staged, []byte("replacement"), SecretFileMode)
	})
	if !errors.Is(err, ErrArtifact) {
		t.Fatalf("expected changed sibling error, got %v", err)
	}
	for name, want := range map[string]string{path: "old", staged: "replacement"} {
		if got, readErr := os.ReadFile(name); readErr != nil || string(got) != want {
			t.Fatalf("%s: got %q, want %q, err=%v", name, got, want, readErr)
		}
	}
}

func TestStageFileUsesDestinationDirectory(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	child := filepath.Join(dir, "child")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(child, link); err != nil {
		t.Fatal(err)
	}
	path := link + "/../feed"
	if err := os.WriteFile(path, []byte("old"), SecretFileMode); err != nil {
		t.Fatal(err)
	}
	root, base, err := OpenParent(path)
	if err != nil {
		t.Fatal(err)
	}
	defer CloseQuietly(root)
	staged, err := StageFile(root, base, []byte("new"), (*os.File).Sync)
	if err != nil {
		t.Fatal(err)
	}
	if data, readErr := os.ReadFile(path); readErr != nil || string(data) != "old" {
		t.Fatalf("live file changed: %q, err=%v", data, readErr)
	}
	sibling := filepath.Join(dir, filepath.Base(staged))
	if data, readErr := ReadRegularBounded(sibling, 3, true); readErr != nil || string(data) != "new" {
		t.Fatalf("staged sibling: %q, err=%v", data, readErr)
	}
	if syncErr := SyncParent(root); syncErr != nil {
		t.Fatal(syncErr)
	}
	if _, _, openErr := OpenParent(filepath.Join(dir, "missing", "feed")); !errors.Is(openErr, os.ErrNotExist) {
		t.Fatalf("missing parent: %v", openErr)
	}
}

func TestOpenParentRejectsNonFileNames(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"", ".", "..", t.TempDir() + "/"} {
		if _, _, err := OpenParent(path); !errors.Is(err, ErrArtifact) {
			t.Fatalf("expected invalid file name for %q: %v", path, err)
		}
	}
}

func TestAtomicWriteLongName(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), strings.Repeat("a", 240))
	if err := AtomicWrite(path, []byte("payload")); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "payload" {
		t.Fatalf("long file name: got %q, err=%v", got, err)
	}
}

func TestAtomicWriteJoinsCleanupFailure(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "feed")
	if err := os.WriteFile(target, []byte("original"), SecretFileMode); err != nil {
		t.Fatal(err)
	}
	var replacement string
	deny := func(tmp *os.File, _, _ int) error {
		replacement = filepath.Join(dir, filepath.Base(tmp.Name()))
		if err := os.Remove(replacement); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(replacement, 0o700); err != nil {
			t.Fatal(err)
		}

		return syscall.EPERM
	}
	err := atomicWriteInternal(target, []byte("replacement"), DefaultConfigMode, deny)
	if !errors.Is(err, ErrPreserveOwner) || !errors.Is(err, syscall.EPERM) || !errors.Is(err, ErrArtifact) {
		t.Fatalf("missing metadata or cleanup failure: %v", err)
	}
	if got, statErr := os.Lstat(replacement); statErr != nil || !got.IsDir() {
		t.Fatalf("replacement directory changed: %v, %v", got, statErr)
	}
	if got, readErr := os.ReadFile(target); readErr != nil || string(got) != "original" {
		t.Fatalf("target = %q, err=%v", got, readErr)
	}
}

func TestAtomicWriteChownFailure(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "frr.conf")
	if err := os.WriteFile(target, []byte("original"), SecretFileMode); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	deny := func(tmp *os.File, uid, gid int) error {
		owner, ok := before.Sys().(*syscall.Stat_t)
		if !ok || tmp.Name() == target || uid != int(owner.Uid) || gid != int(owner.Gid) {
			t.Fatalf("unexpected chown(%s, %d, %d)", tmp.Name(), uid, gid)
		}

		return syscall.EPERM
	}
	err = atomicWriteInternal(target, []byte("replacement"), DefaultConfigMode, deny)
	if !errors.Is(err, ErrPreserveOwner) || !errors.Is(err, syscall.EPERM) {
		t.Fatalf("expected owner and permission errors, got %v", err)
	}
	after, err := os.Stat(target)
	if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() {
		t.Fatalf("target changed: %v, err=%v", after, err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "original" {
		t.Fatalf("target = %q, err=%v", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("unexpected staging residue: %v, err=%v", entries, err)
	}
}

func TestAtomicWriteRejectsUnsafeMetadata(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "config")
	if err := os.Symlink("missing", target); err != nil {
		t.Fatal(err)
	}
	if err := AtomicWrite(target, []byte("new")); !errors.Is(err, ErrArtifact) {
		t.Fatalf("expected symlink rejection, got %v", err)
	}
	if dest, err := os.Readlink(target); err != nil || dest != "missing" {
		t.Fatalf("symlink changed: %q, err=%v", dest, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("old"), SecretFileMode); err != nil {
		t.Fatal(err)
	}
	err := AtomicWrite(filepath.Join(dir, "file", "child"), []byte("new"))
	if !errors.Is(err, syscall.ENOTDIR) || !errors.Is(err, ErrPreserveOwner) {
		t.Fatalf("expected metadata lookup failure, got %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("unexpected output: %v, err=%v", entries, err)
	}
}

func TestAtomicWriteAndReadRegularBounded(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "secret.key")

	if err := AtomicWriteMode(target, []byte("secret-payload"), SecretFileMode); err != nil {
		t.Fatalf("AtomicWriteMode: %v", err)
	}
	got, err := ReadRegularBounded(target, 64, true)
	if err != nil || string(got) != "secret-payload" {
		t.Fatalf("ReadRegularBounded = %q, err=%v", string(got), err)
	}
	if writeErr := AtomicWrite(target, []byte("replacement")); writeErr != nil {
		t.Fatal(writeErr)
	}
	got, err = ReadRegularBounded(target, 64, true)
	if err != nil || string(got) != "replacement" {
		t.Fatalf("replacement = %q, err=%v", got, err)
	}

	// Non-0600 secret must fail closed.
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularBounded(target, 64, true); !errors.Is(err, ErrArtifact) {
		t.Fatalf("expected ErrArtifact on 0644 secret, got %v", err)
	}

	// Symlink must fail closed.
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularBounded(link, 64, false); err == nil {
		t.Fatal("expected symlink rejection")
	}
}

func TestAcquireLockAndAcquireLockWait(t *testing.T) {
	t.Parallel()
	lockPath := filepath.Join(t.TempDir(), "georoute.lock")

	first, err := AcquireLock(lockPath)
	if err != nil {
		t.Fatalf("AcquireLock: %v", err)
	}
	defer CloseQuietly(first)

	if _, err := AcquireLock(lockPath); !errors.Is(err, ErrLocked) {
		t.Fatalf("expected ErrLocked on second lock, got %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()
	if _, err := AcquireLockWait(ctx, lockPath); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded on contended AcquireLockWait, got %v", err)
	}
}

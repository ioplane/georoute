package fsio

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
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

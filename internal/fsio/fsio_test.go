package fsio

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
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

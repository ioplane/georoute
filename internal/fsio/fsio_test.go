//go:build unix

package fsio

import (
	"context"
	"errors"
	"io"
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
	}, nil, nil)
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
	}, nil, nil)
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
	staged, info, err := StageFile(root, base, []byte("new"), (*os.File).Sync)
	if err != nil {
		t.Fatal(err)
	}
	if err = CheckStaged(root, staged, info); err != nil {
		t.Fatal(err)
	}
	if err = RemoveStaged(root, staged, nil); !errors.Is(err, ErrArtifact) {
		t.Fatalf("cleanup without staged identity: %v", err)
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

func TestStageFileStatFailureCleansUp(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	root, base, err := OpenParent(filepath.Join(dir, "feed"))
	if err != nil {
		t.Fatal(err)
	}
	defer CloseQuietly(root)
	name, info, err := StageFile(root, base, []byte("new"), (*os.File).Close)
	if name != "" || info != nil || !errors.Is(err, os.ErrClosed) || !strings.Contains(err.Error(), "stat staged file") {
		t.Fatalf("expected stat failure on closed file: %q, %v", name, err)
	}
	if entries, readErr := os.ReadDir(dir); readErr != nil || len(entries) != 0 {
		t.Fatalf("unexpected staging residue: %v, %v", entries, readErr)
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

func TestAtomicWriteRejectsSwappedSeed(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	root, base, err := OpenParent(filepath.Join(dir, "baseline"))
	if err != nil {
		t.Fatal(err)
	}
	defer CloseQuietly(root)
	foreign := filepath.Join(dir, "foreign")
	if err = os.WriteFile(foreign, []byte("replacement"), SecretFileMode); err != nil {
		t.Fatal(err)
	}
	var staged string
	swap := func(tmp *os.File) error {
		if syncErr := tmp.Sync(); syncErr != nil {
			return syncErr
		}
		staged = filepath.Base(tmp.Name())

		return root.Rename(filepath.Base(foreign), staged)
	}
	_, err = atomicWriteAt(t.Context().Err, root, base, writeBytes([]byte("seed")), SecretFileMode, true,
		(*os.File).Chown, swap, SyncParent)
	if !errors.Is(err, ErrArtifact) {
		t.Fatalf("accepted swapped temporary baseline: %v", err)
	}
	target := filepath.Join(dir, base)
	if _, statErr := os.Lstat(target); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("unexpected publication: %v", statErr)
	}
	if got, readErr := os.ReadFile(filepath.Join(dir, staged)); readErr != nil || string(got) != "replacement" {
		t.Fatalf("swapped seed changed: %q, %v", got, readErr)
	}
	if err = os.WriteFile(target, []byte("previous"), SecretFileMode); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(foreign, []byte("other"), SecretFileMode); err != nil {
		t.Fatal(err)
	}
	_, err = atomicWriteAt(t.Context().Err, root, base, writeBytes([]byte("update")), SecretFileMode, false,
		(*os.File).Chown, swap, SyncParent)
	if !errors.Is(err, ErrArtifact) {
		t.Fatalf("accepted swapped update: %v", err)
	}
	if got, readErr := os.ReadFile(target); readErr != nil || string(got) != "previous" {
		t.Fatalf("previous baseline changed: %q, %v", got, readErr)
	}
	if got, readErr := os.ReadFile(filepath.Join(dir, staged)); readErr != nil || string(got) != "other" {
		t.Fatalf("rename cleanup changed the foreign file: %q, %v", got, readErr)
	}
}

func TestAtomicWriteCanceledPreservesSwappedTemp(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "feed")
	foreign := filepath.Join(dir, "foreign")
	if err := os.WriteFile(foreign, []byte("replacement"), SecretFileMode); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var staged string
	swap := func(tmp *os.File) error {
		if err := tmp.Sync(); err != nil {
			return err
		}
		staged = filepath.Join(dir, filepath.Base(tmp.Name()))
		if err := os.Rename(foreign, staged); err != nil {
			return err
		}
		cancel()

		return nil
	}
	err := AtomicWriteContext(ctx, target, []byte("candidate"), swap)
	if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrArtifact) {
		t.Fatalf("missing cancellation or identity failure: %v", err)
	}
	if got, readErr := os.ReadFile(staged); readErr != nil || string(got) != "replacement" {
		t.Fatalf("foreign file changed: %q, %v", got, readErr)
	}
	if _, statErr := os.Lstat(target); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("unexpected publication: %v", statErr)
	}
}

func TestAtomicWriteRejectsMissingPublication(t *testing.T) {
	t.Parallel()
	root, base, err := OpenParent(filepath.Join(t.TempDir(), "baseline"))
	if err != nil {
		t.Fatal(err)
	}
	defer CloseQuietly(root)
	remove := func(parent *os.Root) error {
		return parent.Remove(base)
	}
	_, err = atomicWriteAt(t.Context().Err, root, base, writeBytes([]byte("new")), SecretFileMode, false,
		(*os.File).Chown, (*os.File).Sync, remove)
	if !errors.Is(err, ErrArtifact) || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing baseline after rename: %v", err)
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
	err := atomicWriteInternal(nil, target, []byte("replacement"), DefaultConfigMode, deny, (*os.File).Sync)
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

func TestQualificationAtomicWriteTransfersOwner(t *testing.T) {
	t.Parallel()
	target := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(target, []byte("old"), SecretFileMode); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	owner, ok := before.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("missing target ownership metadata")
	}
	// The staging file can already have the target UID and GID.
	var staged os.FileInfo
	transfer := func(tmp *os.File, uid, gid int) error {
		if uid != int(owner.Uid) || gid != int(owner.Gid) {
			t.Fatalf("chown(%d, %d), want (%d, %d)", uid, gid, owner.Uid, owner.Gid)
		}
		info, statErr := tmp.Stat()
		if statErr != nil {
			return statErr
		}
		staged = info

		return tmp.Chown(uid, gid)
	}
	if err = atomicWriteInternal(nil, target, []byte("new"), DefaultConfigMode, transfer, (*os.File).Sync); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if staged == nil || os.SameFile(before, after) || !os.SameFile(staged, after) {
		t.Fatal("replacement did not receive the original owner through chown")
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
	err = atomicWriteInternal(nil, target, []byte("replacement"), DefaultConfigMode, deny, (*os.File).Sync)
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

func TestPrivateStateDirectoryAndMode(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	tail := filepath.Join("nested", "state")
	state := filepath.Join(dir, tail)
	path := filepath.Join(state, "key")
	d, err := OpenPrivateDir(dir, info, tail)
	if err != nil {
		t.Fatal(err)
	}
	defer CloseQuietly(d)
	if _, err = d.Read("key", 8); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing state: %v", err)
	}
	if err = d.Write(t.Context(), "key", []byte("old"), true, SyncParent); !errors.Is(err, ErrArtifact) {
		t.Fatalf("write before directory creation: %v", err)
	}
	pinned, err := d.Prepare()
	if err != nil {
		t.Fatal(err)
	}
	if err = d.Write(t.Context(), "key", []byte("old"), true, SyncParent); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err = os.Symlink(state, link); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenPrivateDir(link, pinned, ""); !errors.Is(err, ErrArtifact) {
		t.Fatalf("opened symlink: %v", err)
	}
	if _, err = OpenPrivateDir(state, info, ""); !errors.Is(err, ErrArtifact) {
		t.Fatalf("ignored directory identity: %v", err)
	}
	if err = os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err = d.Write(t.Context(), "key", []byte("new"), false, SyncParent); !errors.Is(err, ErrArtifact) {
		t.Fatalf("insecure mode: %v", err)
	}
	if _, err = OpenPrivateDir(path, pinned, ""); err == nil {
		t.Fatal("opened a regular file as state directory")
	}
	if got, readErr := os.ReadFile(path); readErr != nil || string(got) != "old" {
		t.Fatalf("state changed: %q, %v", got, readErr)
	}
}

func TestPrivateSeedPublication(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"publish", "occupied", "replaced", "replaced-error", "nonempty", "mode"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			checkSeedPublication(t, change)
		})
	}
}

func checkSeedPublication(t *testing.T, change string) {
	t.Helper()
	dir := t.TempDir()
	parent, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	d, err := OpenPrivateDir(dir, parent, "state")
	if err != nil {
		t.Fatal(err)
	}
	defer CloseQuietly(d)
	state := filepath.Join(dir, "state")
	var staged os.FileInfo
	var tmp string
	d.BeforePublish = func() error {
		entries, readErr := os.ReadDir(dir)
		if readErr != nil || len(entries) != 1 {
			t.Fatalf("staged directories: %v, %v", entries, readErr)
		}
		tmp = filepath.Join(dir, entries[0].Name())
		staged, readErr = os.Lstat(tmp)
		if readErr != nil || staged.Mode() != os.ModeDir|privateDirMode {
			t.Fatalf("temporary state directory: %v, %v", staged, readErr)
		}

		return alterSeed(change, tmp, state)
	}
	pinned, err := d.Prepare()
	if change == "publish" {
		current, statErr := os.Lstat(state)
		if err != nil || statErr != nil || !os.SameFile(staged, pinned) || !os.SameFile(pinned, current) {
			t.Fatalf("published identity: %v, %v, %v", pinned, err, statErr)
		}

		return
	}
	if pinned != nil || !errors.Is(err, ErrArtifact) {
		t.Fatalf("accepted invalid seed: %v, %v", pinned, err)
	}
	checkFailedSeed(t, change, tmp, state, staged, err)
}

func checkFailedSeed(t *testing.T, change, tmp, state string, staged os.FileInfo, err error) {
	t.Helper()
	current, statErr := os.Lstat(state)
	if change == "occupied" {
		if !errors.Is(err, os.ErrExist) || statErr != nil || os.SameFile(staged, current) {
			t.Fatalf("replaced empty destination: %v, %v", err, statErr)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("published invalid directory: %v", statErr)
	}
	if change == "replaced-error" {
		if !errors.Is(err, os.ErrPermission) {
			t.Fatalf("lost BeforePublish error: %v", err)
		}
		if got, readErr := os.ReadFile(tmp); readErr != nil || string(got) != "foreign" {
			t.Fatalf("foreign file after failed preparation: %q, %v", got, readErr)
		}

		return
	}
	_, tmpErr := os.Lstat(tmp)
	if change == "replaced" || change == "nonempty" {
		if tmpErr != nil {
			t.Fatalf("removed foreign entry: %v", tmpErr)
		}
	} else if !errors.Is(tmpErr, os.ErrNotExist) {
		t.Fatalf("temporary directory left behind: %v", tmpErr)
	}
}

func alterSeed(change, tmp, state string) error {
	switch change {
	case "occupied":
		return os.Mkdir(state, privateDirMode)
	case "replaced", "replaced-error":
		if err := os.Rename(tmp, tmp+".original"); err != nil {
			return err
		}
		if change == "replaced-error" {
			if err := os.WriteFile(tmp, []byte("foreign"), SecretFileMode); err != nil {
				return err
			}

			return os.ErrPermission
		}

		return os.Mkdir(tmp, privateDirMode)
	case "nonempty":
		return os.WriteFile(filepath.Join(tmp, "key"), []byte("foreign"), SecretFileMode)
	case "mode":
		return os.Chmod(tmp, DefaultDirMode)
	}

	return nil
}

func TestPrivateStatePinnedRead(t *testing.T) {
	t.Parallel()
	state := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(state, privateDirMode); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(state)
	if err != nil {
		t.Fatal(err)
	}
	d, err := OpenPrivateDir(state, info, "")
	if err != nil {
		t.Fatal(err)
	}
	defer CloseQuietly(d)
	if _, err = d.Read("key", 8); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected missing baseline: %v", err)
	}
	if err = d.Write(t.Context(), "key", []byte("old"), true, SyncParent); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink("key", filepath.Join(state, "alias")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alias", "../key", filepath.Join(state, "key")} {
		if _, err = d.Read(name, 8); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("invalid baseline %q: %v", name, err)
		}
		if err = d.Write(t.Context(), name, []byte("new"), false, SyncParent); !errors.Is(err, ErrArtifact) {
			t.Fatalf("accepted invalid write %q: %v", name, err)
		}
	}
	if err = os.Rename(state, state+".old"); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(state, privateDirMode); err != nil {
		t.Fatal(err)
	}
	if got, readErr := d.Read("key", 8); readErr != nil || string(got) != "old" {
		t.Fatalf("lost pinned baseline: %q, %v", got, readErr)
	}
	if err = d.Check(); !errors.Is(err, ErrArtifact) {
		t.Fatalf("accepted replacement before commit: %v", err)
	}
	if err = d.Write(t.Context(), "key", []byte("new"), false, SyncParent); !errors.Is(err, ErrArtifact) {
		t.Fatalf("wrote after directory replacement: %v", err)
	}
	if _, err = os.Stat(filepath.Join(state, "key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("replacement baseline: %v", err)
	}
}

func TestPrivateWriteReplacesPinnedHandle(t *testing.T) {
	t.Parallel()
	state := t.TempDir()
	if err := os.Chmod(state, privateDirMode); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(state)
	if err != nil {
		t.Fatal(err)
	}
	d, err := OpenPrivateDir(state, info, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		current := d.baselines["key"].file
		if closeErr := d.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		if current == nil {
			t.Error("missing published baseline handle")
		} else if _, statErr := current.Stat(); !errors.Is(statErr, os.ErrClosed) {
			t.Errorf("published baseline still open: %v", statErr)
		}
	})
	if err = d.Write(t.Context(), "key", []byte("old"), true, SyncParent); err != nil {
		t.Fatal(err)
	}
	if _, err = d.Open("key", 2); !errors.Is(err, ErrArtifact) {
		t.Fatalf("accepted oversized published baseline: %v", err)
	}
	old, err := d.Open("key", 3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.Open("key", 3); !errors.Is(err, ErrArtifact) {
		t.Fatalf("opened a second reader: %v", err)
	}
	if err = d.Write(t.Context(), "key", []byte("new"), false, SyncParent); err != nil {
		t.Fatal(err)
	}
	if _, err = old.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("previous baseline still open: %v", err)
	}
	if err = os.WriteFile(filepath.Join(state, "key"), []byte("old"), SecretFileMode); err != nil {
		t.Fatal(err)
	}
	if err = d.Check(); !errors.Is(err, ErrArtifact) {
		t.Fatalf("accepted changed replacement: %v", err)
	}
}

func TestPrivateWriteRechecksOpenedBaseline(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"delete", "replace", "appear", "truncate", "overwrite"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			state := t.TempDir()
			if err := os.Chmod(state, privateDirMode); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(state)
			if err != nil {
				t.Fatal(err)
			}
			d, err := OpenPrivateDir(state, info, "")
			if err != nil {
				t.Fatal(err)
			}
			defer CloseQuietly(d)
			path := filepath.Join(state, "key")
			seed := change == "appear"
			original := "old"
			if change == "overwrite" {
				original += strings.Repeat("x", 32<<10)
			}
			var want error
			if seed {
				want = os.ErrNotExist
			} else if err = os.WriteFile(path, []byte(original), SecretFileMode); err != nil {
				t.Fatal(err)
			}
			file, err := d.Open("key", int64(len(original)))
			if !errors.Is(err, want) {
				t.Fatalf("open baseline: %v, want %v", err, want)
			}
			if !seed {
				var head [1]byte
				if n, readErr := file.Read(head[:]); readErr != nil || n != 1 || head[0] != 'o' {
					t.Fatalf("read baseline start: %q, %v", head, readErr)
				}
				if err = d.Check(); err != nil {
					t.Fatal(err)
				}
				var tail [2]byte
				if n, readErr := file.Read(tail[:]); readErr != nil || n != len(tail) || string(tail[:]) != "ld" {
					t.Fatalf("check disturbed baseline offset: %q, %v", tail, readErr)
				}
			}
			expected := "other"
			write := func(tmp io.Writer) error {
				if _, writeErr := io.WriteString(tmp, "candidate"); writeErr != nil {
					return writeErr
				}
				switch change {
				case "delete":
					return os.Remove(path)
				case "truncate":
					expected = ""

					return os.Truncate(path, 0)
				case "overwrite":
					expected = original[:len(original)-1] + "y"

					return os.WriteFile(path, []byte(expected), SecretFileMode)
				}

				return AtomicWriteMode(path, []byte("other"), SecretFileMode)
			}
			err = d.WriteStream(t.Context(), "key", write, seed, SyncParent)
			if !errors.Is(err, ErrArtifact) || !strings.Contains(err.Error(), "before rename") {
				t.Fatalf("accepted %s during baseline write: %v", change, err)
			}
			got, readErr := os.ReadFile(path)
			if change == "delete" {
				if !errors.Is(readErr, os.ErrNotExist) {
					t.Fatalf("recreated baseline: %q, %v", got, readErr)
				}
			} else if readErr != nil || string(got) != expected {
				t.Fatalf("overwrote replacement: %q, %v", got, readErr)
			}
		})
	}
}

func TestPrivateWriteStreamChecksOriginalBytes(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"truncate", "overwrite"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			info, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			d, err := OpenPrivateDir(dir, info, "state")
			if err != nil {
				t.Fatal(err)
			}
			defer CloseQuietly(d)
			if _, err = d.Prepare(); err != nil {
				t.Fatal(err)
			}
			write := func(dst io.Writer) error {
				head := strings.Repeat("x", 32<<10)
				if _, writeErr := io.WriteString(dst, head); writeErr != nil {
					return writeErr
				}
				if _, writeErr := io.WriteString(dst, "a"); writeErr != nil {
					return writeErr
				}
				// Corrupt the temporary file before its final stat and sync.
				files, globErr := filepath.Glob(filepath.Join(dir, "state", ".georoute-tmp-*"))
				if globErr != nil || len(files) != 1 {
					t.Fatalf("staged files: %v, %v", files, globErr)
				}
				if change == "truncate" {
					return os.Truncate(files[0], int64(len(head)))
				}

				return os.WriteFile(files[0], []byte(head+"b"), SecretFileMode)
			}
			if err = d.WriteStream(t.Context(), "key", write, true, SyncParent); !errors.Is(err, ErrArtifact) {
				t.Fatalf("accepted %s of streamed bytes: %v", change, err)
			}
		})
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

func TestSecretOwner(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "artifact")
	if err := os.WriteFile(path, []byte("data"), SecretFileMode); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	euid := os.Geteuid()
	if err = checkSecretOwner(info, euid); err != nil {
		t.Fatal(err)
	}
	if err = checkSecretOwner(info, euid+1); !errors.Is(err, ErrArtifact) {
		t.Fatalf("foreign secret: got %v, want ErrArtifact", err)
	}
	info.Sys().(*syscall.Stat_t).Uid = uint32(euid + 1)
	if err = checkFileAccess(nil, info, true); !errors.Is(err, ErrArtifact) {
		t.Fatalf("foreign secret: got %v, want ErrArtifact", err)
	}
	if err = checkFileAccess(nil, info, false); err != nil {
		t.Fatal(err)
	}
}

func TestReadRegularBoundedSecretPolicy(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "artifact")
	if err := os.WriteFile(path, []byte("data"), SecretFileMode); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularBounded(path, 4, true); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularBounded(path, 4, true); !errors.Is(err, ErrArtifact) {
		t.Fatal(err)
	}
	if _, err := ReadRegularBounded(path, 4, false); err != nil {
		t.Fatal(err)
	}
}

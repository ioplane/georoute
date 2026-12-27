//go:build linux

package fsio

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// DropPages releases clean pages after sequential I/O.
func DropPages(f *os.File) {
	if err := unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED); err != nil {
		return // fail-silent-ok: eviction is advisory and does not affect file integrity.
	}
}

// DisableReadAhead prevents speculative reads across many concurrent sorted runs.
func DisableReadAhead(f *os.File) {
	if err := unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_RANDOM); err != nil {
		return // fail-silent-ok: the kernel may ignore access pattern hints.
	}
}

// CheckSpillDir rejects RAM-backed filesystems before creating sorted runs.
func CheckSpillDir(dir string) error {
	var stat unix.Statfs_t
	if err := unix.Statfs(dir, &stat); err != nil {
		return fmt.Errorf("stat spill filesystem: %w", err)
	}
	if stat.Type == unix.TMPFS_MAGIC || stat.Type == unix.RAMFS_MAGIC {
		return fmt.Errorf("spill requires a disk-backed directory: %w", os.ErrInvalid)
	}

	return nil
}

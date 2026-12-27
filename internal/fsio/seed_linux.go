package fsio

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func renameSeed(parent *os.Root, tmp, name string) error {
	dir, err := parent.Open(".")
	if err != nil {
		return fmt.Errorf("open state parent: %w", err)
	}
	defer CloseQuietly(dir)
	fd := int(dir.Fd())
	if err = unix.Renameat2(fd, tmp, fd, name, unix.RENAME_NOREPLACE); err != nil {
		return fmt.Errorf("%w: publish state directory %s: %w", ErrArtifact, name, err)
	}

	return nil
}

//go:build unix && !linux && !darwin

package fsio

import (
	"errors"
	"fmt"
	"os"
)

func renameSeed(parent *os.Root, tmp, name string) error {
	// shortcut: an empty destination can race Lstat, use an exclusive rename when the OS supports it.
	_, err := parent.Lstat(name)
	if err == nil {
		return fmt.Errorf("%w: publish state directory %s: %w", ErrArtifact, name, os.ErrExist)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect state destination %s: %w", name, err)
	}
	if err = parent.Rename(tmp, name); err != nil {
		return fmt.Errorf("publish state directory %s: %w", name, err)
	}

	return nil
}

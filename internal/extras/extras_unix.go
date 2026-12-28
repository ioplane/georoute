//go:build unix

package extras

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"

	"golang.org/x/sys/unix"

	"github.com/ioplane/georoute/internal/fsio"
)

// Load reads an optional single-family operator CIDR file (returning nil, nil
// when path is empty) and masks noncanonical host bits while rejecting /0.
func Load(path string, family int) ([]netip.Prefix, error) {
	if path == "" {
		return nil, nil
	}

	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("extras file %s: %w", path, err)
		}

		return nil, fmt.Errorf("open extras %s: %w", path, err)
	}
	defer fsio.CloseQuietly(f)

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat extras %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s: must be a regular file", ErrInvalidPrefix, path)
	}
	if info.Size() > MaxFileBytes {
		return nil, fmt.Errorf("%w: %s: %d > %d bytes", ErrTooLarge, path, info.Size(), MaxFileBytes)
	}

	return scanLines(f, path, family)
}

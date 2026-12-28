//go:build windows

package extras

import (
	"bytes"
	"fmt"
	"net/netip"

	"github.com/ioplane/georoute/internal/fsio"
)

// Load reads a bounded single-family list.
func Load(path string, family int) ([]netip.Prefix, error) {
	if path == "" {
		return nil, nil
	}
	b, err := fsio.ReadRegularBounded(path, MaxFileBytes, false)
	if err != nil {
		return nil, fmt.Errorf("read extras: %w", err)
	}
	return scanLines(bytes.NewReader(b), path, family)
}

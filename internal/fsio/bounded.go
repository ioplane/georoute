// Package fsio provides bounded file reads and atomic replacement.
package fsio

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// SecretFileMode restricts access to the owner.
const SecretFileMode = os.FileMode(0o600)

// ErrArtifact indicates an invalid or replaced file or directory.
var ErrArtifact = errors.New("invalid file artifact")

func readRegularBounded(file *os.File, limit int64, secret bool) ([]byte, error) {
	stat, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat artifact: %w", err)
	}
	if err = checkFileAccess(file, stat, secret); err != nil {
		return nil, err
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

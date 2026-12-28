//go:build unix

package client

import (
	"os"
	"path/filepath"
)

func checkSocket(path string) error {
	info, err := os.Lstat(path)
	if err != nil || !filepath.IsAbs(path) || info.Mode() != os.ModeSocket|0o600 && info.Mode() != os.ModeSocket|0o660 {
		return ErrInput
	}
	return nil
}

//go:build !linux

package fsio

import "os"

// DropPages is a Linux-only page cache hint.
func DropPages(_ *os.File) {}

// DisableReadAhead is a Linux-only access pattern hint.
func DisableReadAhead(_ *os.File) {}

// CheckSpillDir checks Linux filesystem types only.
func CheckSpillDir(_ string) error { return nil }

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// Family-specific error values let callers errors.Is on parser failures
// without parsing the string payload.
var (
	errExtrasFamilyMismatch = errors.New("extras prefix family does not match flag")
	errExtrasInvalidPrefix  = errors.New("extras prefix invalid")
	errExtrasTooLarge       = errors.New("extras file exceeds maximum size")
	errExtrasLineTooLong    = errors.New("extras line exceeds maximum length")
)

const (
	extrasFamilyV4     = 4
	extrasFamilyV6     = 6
	extrasMaxFileBytes = 1 << 20
	extrasMaxLineBytes = 4096
	utf8BOM            = "\xef\xbb\xbf"
)

// loadExtras reads a plain-text prefix list and returns the validated
// netip.Prefix values for the requested family. Default routes (/0) and
// IPv4-mapped IPv6 addresses are rejected fail-closed.
func loadExtras(path string, family int) ([]netip.Prefix, error) {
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
	defer closeBestEffort(f)

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat extras %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s: must be a regular file", errExtrasInvalidPrefix, path)
	}
	if info.Size() > extrasMaxFileBytes {
		return nil, fmt.Errorf("%w: %s: %d > %d bytes",
			errExtrasTooLarge, path, info.Size(), extrasMaxFileBytes)
	}

	return scanExtrasLines(f, path, family)
}

func scanExtrasLines(f *os.File, path string, family int) ([]netip.Prefix, error) {
	var out []netip.Prefix
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, extrasMaxLineBytes), extrasMaxLineBytes)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		raw := scanner.Text()
		if lineNo == 1 {
			raw = strings.TrimPrefix(raw, utf8BOM)
		}
		if i := strings.IndexByte(raw, '#'); i >= 0 {
			raw = raw[:i]
		}
		clean := strings.TrimSpace(raw)
		if clean == "" {
			continue
		}

		prefix, parseErr := parseExtraPrefix(clean, path, lineNo, family)
		if parseErr != nil {
			return nil, parseErr
		}
		out = append(out, prefix)
	}
	err := scanner.Err()
	if err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("%w: %s:%d (limit %d bytes)",
				errExtrasLineTooLong, path, lineNo+1, extrasMaxLineBytes)
		}

		return nil, fmt.Errorf("scan extras %s: %w", path, err)
	}

	return out, nil
}

func parseExtraPrefix(clean, path string, lineNo, family int) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(clean)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%w: %s:%d: %q: %w",
			errExtrasInvalidPrefix, path, lineNo, clean, err)
	}
	if !matchesFamily(prefix, family) {
		return netip.Prefix{}, fmt.Errorf("%w: %s:%d: %q: want v%d",
			errExtrasFamilyMismatch, path, lineNo, clean, family)
	}
	if prefix.Bits() == 0 {
		return netip.Prefix{}, fmt.Errorf("%w: %s:%d: default route %s is forbidden",
			errExtrasInvalidPrefix, path, lineNo, clean)
	}

	return prefix.Masked(), nil
}

func matchesFamily(p netip.Prefix, family int) bool {
	if !p.IsValid() || p.Addr().Is4In6() {
		return false
	}
	switch family {
	case extrasFamilyV4:
		return p.Addr().Is4()
	case extrasFamilyV6:
		return p.Addr().Is6()
	default:
		return false
	}
}

// Package extras loads operator-maintained CIDR lists, exclusion lists, and
// blocklists with O_NOFOLLOW, UTF-8 BOM handling, inline comment stripping,
// and fail-closed /0 and 4-in-6 rejection.
package extras

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/ioplane/georoute/internal/fsio"
)

const (
	// FamilyV4 selects IPv4-only prefix lists.
	FamilyV4 = 4
	// FamilyV6 selects IPv6-only prefix lists.
	FamilyV6 = 6
	// MaxFileBytes caps plain-text CIDR files at 1 MiB.
	MaxFileBytes = 1 << 20
	// MaxLineBytes caps individual lines at 4096 bytes.
	MaxLineBytes = 4096
	utf8BOM      = "\xef\xbb\xbf"
)

var (
	// ErrFamilyMismatch reports a prefix whose family does not match FamilyV4/FamilyV6.
	ErrFamilyMismatch = errors.New("extras prefix family does not match flag")
	// ErrInvalidPrefix reports a malformed, /0, non-regular, or 4-in-6 CIDR line.
	ErrInvalidPrefix = errors.New("extras prefix invalid")
	// ErrTooLarge reports a file exceeding MaxFileBytes.
	ErrTooLarge = errors.New("extras file exceeds maximum size")
	// ErrLineTooLong reports a line exceeding MaxLineBytes.
	ErrLineTooLong = errors.New("extras line exceeds maximum length")
	// ErrEmptyCIDRFile reports an exclusion or blocklist file with zero prefixes.
	ErrEmptyCIDRFile = errors.New("empty CIDR file")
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

// Parse validates operator prefixes from a bounded file snapshot.
func Parse(f *io.SectionReader, path string, family int) ([]netip.Prefix, error) {
	if f.Size() > MaxFileBytes {
		return nil, fmt.Errorf("%w: %s: %d > %d bytes", ErrTooLarge, path, f.Size(), MaxFileBytes)
	}

	return scanLines(f, path, family)
}

func scanLines(f io.Reader, path string, family int) ([]netip.Prefix, error) {
	var out []netip.Prefix
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, MaxLineBytes), MaxLineBytes)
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
	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("%w: %s:%d (limit %d bytes)", ErrLineTooLong, path, lineNo+1, MaxLineBytes)
		}

		return nil, fmt.Errorf("scan extras %s: %w", path, err)
	}

	return out, nil
}

func parseExtraPrefix(clean, path string, lineNo, family int) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(clean)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%w: %s:%d: %q: %w", ErrInvalidPrefix, path, lineNo, clean, err)
	}
	if !matchesFamily(prefix, family) {
		return netip.Prefix{}, fmt.Errorf("%w: %s:%d: %q: want v%d", ErrFamilyMismatch, path, lineNo, clean, family)
	}
	if prefix.Bits() == 0 {
		return netip.Prefix{}, fmt.Errorf("%w: %s:%d: default route %s is forbidden", ErrInvalidPrefix, path, lineNo, clean)
	}

	return prefix.Masked(), nil
}

func matchesFamily(p netip.Prefix, family int) bool {
	if !p.IsValid() || p.Addr().Is4In6() {
		return false
	}
	switch family {
	case FamilyV4:
		return p.Addr().Is4()
	case FamilyV6:
		return p.Addr().Is6()
	default:
		return false
	}
}

// ReadCanonicalCIDRs reads a mixed-family CIDR file (diff inputs, blocklists,
// protected exclusions) requiring canonical masked prefixes.
func ReadCanonicalCIDRs(path string) ([]netip.Prefix, error) {
	data, err := fsio.ReadRegularBounded(path, MaxFileBytes, false)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	return ParseCanonicalCIDRs(data, path)
}

// ParseCanonicalCIDRs parses bounded mixed-family CIDR data from source.
func ParseCanonicalCIDRs(data []byte, source string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	err := VisitCanonicalCIDRs(data, source, func(p netip.Prefix) error {
		out = append(out, p)

		return nil
	})
	if err != nil {
		return nil, err
	}

	return out, nil
}

// VisitCanonicalCIDRs validates each line before forwarding it to a private staging area.
func VisitCanonicalCIDRs(data []byte, source string, visit func(netip.Prefix) error) error {
	i := 0
	for line := range strings.SplitSeq(string(data), "\n") {
		i++
		if i == 1 {
			line = strings.TrimPrefix(line, utf8BOM)
		}
		content, _, _ := strings.Cut(line, "#")
		s := strings.TrimSpace(content)
		if s == "" {
			continue
		}
		p, parseErr := netip.ParsePrefix(s)
		if parseErr != nil || p != p.Masked() || p.Addr().Is4In6() {
			return fmt.Errorf("%w: %s:%d: invalid CIDR %q", ErrInvalidPrefix, source, i, s)
		}
		if err := visit(p); err != nil {
			return fmt.Errorf("%s:%d: %w", source, i, err)
		}
	}

	return nil
}

// LoadNonEmptyCanonicalCIDRs reads canonical CIDRs and fails closed if empty.
func LoadNonEmptyCanonicalCIDRs(path string) ([]netip.Prefix, error) {
	out, err := ReadCanonicalCIDRs(path)
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrEmptyCIDRFile, path)
	}

	return out, nil
}

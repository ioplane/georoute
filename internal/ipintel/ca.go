package ipintel

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"syscall"
)

const (
	// MaxCAFileBytes caps custom PEM CA bundles at 1 MiB.
	MaxCAFileBytes = 1 << 20
)

var (
	// ErrInvalidCAFile reports a malformed, non-regular, or oversized PEM CA bundle.
	ErrInvalidCAFile = errors.New("invalid CA certificate bundle")
	// ErrInvalidBlocklistName reports an invalid or duplicate --ipintel-blocklists name.
	ErrInvalidBlocklistName = errors.New("invalid IP intelligence blocklist name")
	// ErrEmptyBlocklist reports an upstream blocklist returning zero entries.
	ErrEmptyBlocklist = errors.New("empty IP intelligence blocklist")

	blocklistPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}$`)
)

// ParseBlocklistNames validates and deduplicates comma-separated blocklist identifiers.
func ParseBlocklistNames(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, name := range parts {
		if !blocklistPattern.MatchString(name) {
			return nil, fmt.Errorf("%w: %q", ErrInvalidBlocklistName, name)
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("%w: duplicate %q", ErrInvalidBlocklistName, name)
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}

	return out, nil
}

// LoadCertPool strictly parses a PEM CERTIFICATE bundle from a regular O_NOFOLLOW file.
func LoadCertPool(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil //nolint:nilnil // Empty CA path uses system trust roots.
	}
	data, err := readCABundleBytes(path)
	if err != nil {
		return nil, err
	}

	return parseStrictPEMCertPool(data, path)
}

func readCABundleBytes(path string) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open %s: %w", ErrInvalidCAFile, path, err)
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			return // fail-silent-ok: best-effort close of read-only CA descriptor
		}
	}()

	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: stat %s: %w", ErrInvalidCAFile, path, err)
	}
	if !info.Mode().IsRegular() || info.Size() > MaxCAFileBytes {
		return nil, fmt.Errorf("%w: %s must be a regular file <= %d bytes", ErrInvalidCAFile, path, MaxCAFileBytes)
	}
	data, err := io.ReadAll(io.LimitReader(file, MaxCAFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %w", ErrInvalidCAFile, path, err)
	}
	if int64(len(data)) > MaxCAFileBytes {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", ErrInvalidCAFile, path, MaxCAFileBytes)
	}

	return data, nil
}

func parseStrictPEMCertPool(data []byte, path string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	rest := data
	count := 0
	for {
		trimmed := bytes.TrimLeft(rest, " \t\r\n")
		if len(trimmed) == 0 {
			break
		}
		if !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
			return nil, fmt.Errorf("%w: unexpected non-PEM data in %s", ErrInvalidCAFile, path)
		}
		var block *pem.Block
		block, rest = pem.Decode(trimmed)
		if block == nil {
			return nil, fmt.Errorf("%w: malformed PEM block in %s", ErrInvalidCAFile, path)
		}
		if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, fmt.Errorf("%w: unexpected PEM block %q in %s", ErrInvalidCAFile, block.Type, path)
		}
		cert, parseErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil {
			return nil, fmt.Errorf("%w: parse certificate in %s: %w", ErrInvalidCAFile, path, parseErr)
		}
		pool.AddCert(cert)
		count++
	}
	if count == 0 {
		return nil, fmt.Errorf("%w: no certificates in %s", ErrInvalidCAFile, path)
	}

	return pool, nil
}

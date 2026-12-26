package ipintel

import (
	"bytes"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"syscall"
)

const (
	maxToken       = 8192
	tokenReadSlack = 2
	tokenFileMode  = 0o600
	redaction      = "[REDACTED]"
)

var (
	errToken = errors.New("invalid or unavailable bearer token")
	bearer   = regexp.MustCompile(`^[a-zA-Z0-9._~+/-]+=*$`)
)

// Token shares erasable bearer material across copies.
type (
	Token    struct{ *material }
	material struct{ secret []byte }
)

func (Token) String() string { return redaction }

// GoString redacts debug output.
func (Token) GoString() string { return redaction }

// Zero disables all copies. Call after requests have stopped.
func (t Token) Zero() {
	if m := t.material; m != nil {
		clear(m.secret)
		m.secret = nil
	}
}

// WithSecret invokes fn with the underlying credential if still live.
func (t Token) WithSecret(fn func(secret string) error) error {
	if t.material == nil || len(t.secret) == 0 {
		return errToken
	}

	return fn(string(t.secret))
}

// Redact replaces any occurrence of the live secret in text with [REDACTED].
func (t Token) Redact(text string) string {
	if t.material == nil || len(t.secret) == 0 || text == "" {
		return text
	}

	return strings.ReplaceAll(text, string(t.secret), redaction)
}

// TokenFromBytes copies a bearer credential. The caller owns raw.
func TokenFromBytes(raw []byte) (*Token, error) {
	if len(raw) == 0 || len(raw) > maxToken || !bearer.Match(raw) {
		return nil, errToken
	}

	return &Token{&material{bytes.Clone(raw)}}, nil
}

// LoadTokenFile reads a regular mode-0600 file with an optional trailing newline.
func LoadTokenFile(path string) (*Token, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errToken
	}
	defer closeBodyQuietly(f)
	info, err := f.Stat()
	if err != nil || info.Mode() != tokenFileMode {
		return nil, errToken
	}
	buf := make([]byte, maxToken+tokenReadSlack)
	defer clear(buf)
	n, err := io.ReadFull(f, buf)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, errToken
	}
	trimmed := bytes.TrimSuffix(buf[:n], []byte("\n"))
	trimmed = bytes.TrimSuffix(trimmed, []byte("\r"))

	return TokenFromBytes(trimmed)
}

func closeBodyQuietly(c io.Closer) {
	if err := c.Close(); err != nil {
		return // fail-silent-ok: best-effort cleanup of read-only descriptor
	}
}

package ipintel

import (
	"bytes"
	"errors"
	"io"
	"os"
	"regexp"
	"syscall"
)

const (
	maxToken  = 8192
	redaction = "[REDACTED]"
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
	if t.material != nil {
		clear(t.secret)
		t.secret = nil
	}
}

// TokenFromBytes copies a bearer credential. The caller owns raw.
func TokenFromBytes(raw []byte) (*Token, error) {
	if len(raw) > maxToken || !bearer.Match(raw) {
		return nil, errToken
	}
	return &Token{&material{bytes.Clone(raw)}}, nil
}

// LoadTokenFile reads a regular mode-0600 file with an optional final LF.
func LoadTokenFile(path string) (*Token, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errToken
	}
	defer func() { _ = f.Close() }() // fail-silent-ok: read-only descriptor
	info, err := f.Stat()
	if err != nil || info.Mode() != 0o600 {
		return nil, errToken
	}
	buf := make([]byte, maxToken+2)
	defer clear(buf)
	n, err := io.ReadFull(f, buf)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, errToken
	}
	return TokenFromBytes(bytes.TrimSuffix(buf[:n], []byte("\n")))
}

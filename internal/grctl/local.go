package grctl

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/spf13/cobra"

	"github.com/ioplane/georoute/internal/controlplane/client"
	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/extras"
	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/manifest"
)

const (
	manifestLimit = 4 << 10
	feedLimit     = 32 << 20
	profileLimit  = 1 << 20
)

func read(path string, limit int64, secret bool) ([]byte, error) {
	b, err := fsio.ReadRegularBounded(path, limit, secret)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", client.ErrInput, err)
	}
	return b, nil
}
func flag(cmd *cobra.Command, name string) string { return cmd.Flags().Lookup(name).Value.String() }
func verify(cmd *cobra.Command, w io.Writer) (any, error) {
	domains := map[string]manifest.Domain{
		"gobgp-v1": manifest.DomainGoBGPV1, "gobgp-v2-json": manifest.DomainGoBGPV2JSON,
		"gobgp-v2-ndjson": manifest.DomainGoBGPV2NDJSON, "ocserv-v1": manifest.DomainOcservV1,
	}
	d, ok := domains[flag(cmd, "domain")]
	if !ok {
		return nil, invalid("domain")
	}
	limit := int64(feedLimit)
	if d == manifest.DomainOcservV1 {
		limit = profileLimit
	}
	raw, err := read(flag(cmd, "key-file"), keyLimit, true)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	key, err := manifest.ParseKey(bytes.TrimSuffix(raw, []byte{'\n'}))
	if err != nil {
		return nil, invalid("key-file")
	}
	defer key.Zero()
	envelope := func() ([]byte, error) { return read(flag(cmd, "manifest"), manifestLimit, false) }
	artifact := func() ([]byte, error) { return read(flag(cmd, "artifact"), limit, false) }
	if err = key.VerifyPairForDomain(d, envelope, artifact); err != nil {
		if errors.Is(err, client.ErrInput) {
			return nil, fmt.Errorf("read signed pair: %w", err)
		}
		return nil, fmt.Errorf("verify manifest: %w", err)
	}
	if d != manifest.DomainGoBGPV1 {
		if err = write(w, []byte("Signature verified. Artifact content was not verified.\n")); err != nil {
			return nil, err
		}
	}
	return map[string]bool{"verified": true}, nil
}

var fraction = regexp.MustCompile(`^(0|[1-9][0-9]*)/[1-9][0-9]*$`)

func diff(cmd *cobra.Command) (any, error) {
	const ratio = "max-drop-ratio"
	var limit big.Rat
	if cmd.Flags().Changed(ratio) {
		s := flag(cmd, ratio)
		if !fraction.MatchString(s) {
			return nil, invalid(ratio)
		}
		if _, ok := limit.SetString(s); !ok || limit.Num().Cmp(limit.Denom()) > 0 {
			return nil, invalid(ratio)
		}
	}
	prev, err := extras.LoadNonEmptyCanonicalCIDRs(flag(cmd, "prev"))
	if err != nil {
		return nil, invalid("prev")
	}
	next, err := extras.LoadNonEmptyCanonicalCIDRs(flag(cmd, "next"))
	if err != nil {
		return nil, invalid("next")
	}
	changes, err := cover.Diff(prev, next)
	if err != nil {
		return nil, invalid("snapshots")
	}
	data, err := changes.CanonicalJSON()
	if err != nil {
		return nil, fmt.Errorf("diff: %w", err)
	}
	if cmd.Flags().Changed(ratio) && changes.DropRatio.Cmp(&limit) > 0 {
		return jsontext.Value(data), &client.CommandError{
			Code: client.Conflict, Message: "drop ratio exceeded",
			Reason: "DROP_RATIO_EXCEEDED",
		}
	}
	return jsontext.Value(data), nil
}

// ReadPublicKey reads one OpenSSH Ed25519 public key, including its optional comment.
func ReadPublicKey(path string) (string, error) {
	const maxPublicKey = 4096
	raw, err := read(path, maxPublicKey, false)
	if err != nil {
		return "", err
	}
	line := bytes.TrimSuffix(raw, []byte{'\n'})
	key, _, options, rest, err := ssh.ParseAuthorizedKey(line)
	if err != nil || !utf8.Valid(line) || bytes.IndexFunc(line, unicode.IsControl) >= 0 ||
		!bytes.HasPrefix(line, []byte(ssh.KeyAlgoED25519+" ")) || key.Type() != ssh.KeyAlgoED25519 ||
		len(options) != 0 || len(rest) != 0 {
		return "", invalid("public-key-file")
	}
	return string(line), nil
}

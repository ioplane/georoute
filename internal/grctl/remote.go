package grctl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/ioplane/georoute/internal/controlplane/client"
)

func (cli *commandLine) password(ctx context.Context) ([]byte, error) {
	f, ok := cli.input.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return nil, client.ErrAuth
	}
	if err := write(cli.stderr, []byte("Passphrase: ")); err != nil {
		return nil, err
	}
	pass, err := terminalPassword(ctx, f)
	if errors.Is(err, context.Canceled) {
		return pass, context.Canceled
	}
	if err != nil {
		return pass, client.ErrAuth
	}
	return pass, write(cli.stderr, []byte("\n"))
}

func master(path string) (client.SecretKey, error) {
	raw, err := read(path, keyLimit, true)
	if errors.Is(err, os.ErrNotExist) {
		return nil, client.ErrAuth
	}
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	b := bytes.TrimSuffix(raw, []byte{'\n'})
	if len(b) != sha256.Size*2 {
		return nil, invalid(hmacFile)
	}
	k := make(client.SecretKey, sha256.Size)
	if _, err = hex.Decode(k, b); err != nil {
		k.Zero()
		return nil, invalid(hmacFile)
	}
	return k, nil
}

func (v settings) complete() bool {
	return v[endpoint] != "" && v[principal] != "" && v[keyID] != "" && v[audience] != ""
}

func (cli *commandLine) connect(ctx context.Context, v settings) (*client.Client, error) {
	id := client.Identity{
		Principal: v[principal], KeyID: v[keyID], Audience: v[audience],
		Fingerprint: v[fingerprint], Prompt: cli.prompt,
	}
	if !v.complete() {
		return nil, invalid("connection settings")
	}
	if runtime.GOOS == "windows" && os.Getenv("SSH_AUTH_SOCK") != "" {
		return nil, invalid("SSH_AUTH_SOCK")
	}
	var ca, cert, key []byte
	var err error
	if !strings.HasPrefix(v[endpoint], "unix://") {
		ca, err = read(v[caFile], caLimit, false)
		if err != nil {
			return nil, err
		}
	}
	if v[certFile] != "" {
		cert, err = read(v[certFile], fileLimit, false)
		if err != nil {
			return nil, err
		}
		key, err = read(v[clientKey], fileLimit, true)
		if err != nil {
			return nil, err
		}
		defer clear(key)
	}
	if v[auth] == automation {
		id.Master, err = master(v[hmacFile])
		if err != nil {
			return nil, err
		}
	} else if v[identityFile] != "" {
		id.ReadIdentity = func() ([]byte, error) {
			raw, e := read(v[identityFile], fileLimit, true)
			if errors.Is(e, os.ErrNotExist) {
				return nil, client.ErrAuth
			}
			return raw, e
		}
	}
	c, err := client.New(ctx, v[endpoint], os.Getenv("TRACEPARENT"), id, ca, cert, key)
	if err != nil {
		id.Master.Zero()
		return nil, fmt.Errorf("connect: %w", err)
	}
	return c, nil
}

//nolint:nonamedreturns // Preserve close errors when deferring key erasure.
func (cli *commandLine) remote(ctx context.Context, cmd *cobra.Command, args []string,
	v settings,
) (result any, err error) {
	cc := v[country]
	if cmd.Flags().Lookup(country) != nil && cc != "" && !client.ValidCountry(cc) {
		return nil, invalid(country)
	}
	c, err := cli.connect(ctx, v)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, c.Close()) }()
	return executeRemote(ctx, c, cmd, args, cc)
}

func executeRemote(ctx context.Context, c *client.Client, cmd *cobra.Command, args []string, cc string) (any, error) {
	switch cmd.CommandPath() {
	case "grctl health":
		return response(c.Health(ctx))
	case "grctl status":
		return response(c.Status(ctx, cc))
	case "grctl auth whoami", "grctl auth test":
		return response(c.WhoAmI(ctx))
	case "grctl run":
		return start(ctx, c, cmd, cc)
	case "grctl prefixes":
		return prefixes(ctx, c, cmd, cc)
	case "grctl breaker list":
		kind := flag(cmd, "target")
		if cmd.Flags().Changed("target") && !validTarget(kind) {
			return nil, invalid("target")
		}
		return response(c.BreakerList(ctx, cc, kind))
	case "grctl breaker show":
		return response(c.BreakerShow(ctx, args[0]))
	case "grctl targets list":
		return response(c.TargetsList(ctx))
	case "grctl targets show":
		return response(c.TargetsShow(ctx, args[0]))
	default:
		return nil, client.ErrInput
	}
}

func response(r client.Result, err error) (any, error) {
	if err != nil {
		return nil, fmt.Errorf("request: %w", err)
	}
	return r, nil
}

func validTarget(s string) bool {
	return slices.Contains([]string{"frr", "iosxe", "file", "gobgp-feed", "ocserv"}, s)
}

var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,512}$`)

func prefixes(ctx context.Context, c *client.Client, cmd *cobra.Command, cc string) (any, error) {
	const defaultLimit = 100
	const maxLimit = 1000
	p := client.PrefixQuery{
		Country: cc, Limit: defaultLimit, Family: flag(cmd, "family"),
		Policy: flag(cmd, "policy"), Cursor: flag(cmd, "page-token"),
	}
	if cc == "" || cmd.Flags().Changed("family") && !slices.Contains([]string{"all", "ipv4", "ipv6"}, p.Family) ||
		cmd.Flags().Changed("policy") && !slices.Contains([]string{"201", "202", "203"}, p.Policy) ||
		cmd.Flags().Changed("page-token") && !tokenPattern.MatchString(p.Cursor) {
		return nil, invalid("prefix filters")
	}
	if cmd.Flags().Changed("limit") {
		n, err := strconv.ParseUint(flag(cmd, "limit"), 10, 32)
		if err != nil || n < 1 || n > maxLimit {
			return nil, invalid("limit")
		}
		p.Limit = uint32(n)
	}
	return response(c.Prefixes(ctx, p))
}

func start(ctx context.Context, c *client.Client, cmd *cobra.Command, cc string) (any, error) {
	req := client.RunRequest{
		Country: cc, Target: flag(cmd, "target"), Reason: flag(cmd, "reason"),
		DryRun: flag(cmd, "dry-run") == "true",
	}
	if cc == "" || !validTarget(req.Target) || !validReason(req.Reason) {
		return nil, invalid("run")
	}
	key := flag(cmd, "idempotency-key")
	if !cmd.Flags().Changed("idempotency-key") {
		key = uuid.NewString()
	}
	r, err := c.StartRun(ctx, req, key)
	if err == nil && flag(cmd, "wait") == "true" {
		r, err = wait(ctx, c, r)
	}
	if err != nil {
		f := client.Classify(err)
		if ctx.Err() != nil {
			f = client.Classify(ctx.Err())
		}
		if f.Code == client.Interrupted || f.Code == client.Runtime {
			f.Message = fmt.Sprintf("%s (Idempotency-Key: %s)", f.Message, key)
			return nil, &f
		}
	}
	if err != nil && r == nil {
		return nil, fmt.Errorf("run: %w", err)
	}
	return r, err
}

func wait(ctx context.Context, c *client.Client, r client.Result) (client.Result, error) {
	const interval = 250 * time.Millisecond
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	id, ok := r["run_id"].(string)
	if !ok || id == "" {
		return nil, client.ErrResponse
	}
	for {
		if r["run_id"] != id {
			return nil, client.ErrResponse
		}
		if r["failure_reason"] == "BREAKER_BLOCKED" || r["state"] == "blocked" {
			return r, &client.CommandError{
				Code: client.Conflict, Reason: "BREAKER_BLOCKED",
				Message: "circuit breaker blocked run",
			}
		}
		switch r["state"] {
		case "succeeded":
			return r, nil
		case "failed":
			return r, &client.CommandError{Code: client.Runtime, Reason: "RUN_FAILED", Message: "run failed"}
		case "accepted", "running":
		default:
			return nil, client.ErrResponse
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("poll: %w", ctx.Err())
		case <-ticker.C:
			next, err := c.GetRun(ctx, id)
			if err != nil {
				return nil, fmt.Errorf("poll: %w", err)
			}
			r = next
		}
	}
}

func validReason(s string) bool {
	const maxReason = 256
	return s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= maxReason &&
		strings.IndexFunc(s, unicode.IsControl) < 0
}

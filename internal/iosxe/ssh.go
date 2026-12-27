package iosxe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/ioplane/georoute/internal/fsio"
)

const (
	iosxePTYHeight = 2000
	iosxePTYWidth  = 512
	maxSSHKeyBytes = 64 << 10
	maxOutputBytes = 8 << 20
	showScript     = "terminal length 0\n" +
		"show running-config | section ^(ip prefix-list |ip route |route-map |router bgp |end$)\nexit\n"
)

var (
	// ErrOutputTruncated reports a script exceeding the shared stdout and stderr limit.
	ErrOutputTruncated = errors.New("iosxe SSH output limit exceeded")
	// ErrApplyRejected reports an IOS XE CLI error.
	ErrApplyRejected = errors.New("iosxe apply rejected")
	// ErrPostcheckFailed reports missing prefix-list, route-map, or BGP redistribute-static state after apply.
	ErrPostcheckFailed = errors.New("iosxe postcheck failed")
	// ErrSaveRejected reports a failed or unconfirmed `write memory` invocation.
	ErrSaveRejected = errors.New("iosxe save rejected")
)

type outputBudget struct {
	cancel    context.CancelCauseFunc
	remaining int
	mu        sync.Mutex
}

type lockedBuffer struct {
	budget *outputBudget
	buf    bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.budget.mu.Lock()
	defer b.budget.mu.Unlock()

	if len(p) > b.budget.remaining {
		b.budget.cancel(ErrOutputTruncated)

		return 0, ErrOutputTruncated
	}

	n, err := b.buf.Write(p)
	b.budget.remaining -= n
	if err != nil {
		return n, fmt.Errorf("buffer write: %w", err)
	}

	return n, nil
}

type shellOutput struct {
	stdout lockedBuffer
	stderr lockedBuffer
}

func newShellOutput(limit int, cancel context.CancelCauseFunc) *shellOutput {
	budget := &outputBudget{cancel: cancel, remaining: limit}

	return &shellOutput{
		stdout: lockedBuffer{budget: budget},
		stderr: lockedBuffer{budget: budget},
	}
}

func (out *shellOutput) attach(session *ssh.Session) {
	session.Stdout = &out.stdout
	session.Stderr = &out.stderr
}

type shellResult struct {
	stdout string
	stderr string
}

func (out *shellOutput) result() shellResult {
	return shellResult{stdout: out.stdout.buf.String(), stderr: out.stderr.buf.String()}
}

// SSHExchange runs one script and returns stdout and stderr. A nil exchange uses the SSH client.
type SSHExchange func(context.Context, string) (string, string, error)

// ApplyOverSSH verifies running state in a separate shell so even bare configuration echoes cannot match.
func ApplyOverSSH(ctx context.Context, cfg Config, candidate string, logger *slog.Logger) error {
	if cfg.Exchange == nil {
		return runScripts(cfg, candidate, logger, func(script string, check func() error) (shellResult, error) {
			return runSSHScript(ctx, cfg, script, check)
		})
	}

	return applyScripts(cfg, candidate, logger, func(script string) (shellResult, error) {
		stdout, stderr, err := cfg.Exchange(ctx, script)

		return shellResult{stdout: stdout, stderr: stderr}, err
	})
}

func applyScripts(cfg Config, candidate string, logger *slog.Logger, run func(string) (shellResult, error)) error {
	return runScripts(cfg, candidate, logger, func(script string, check func() error) (shellResult, error) {
		if check != nil {
			if err := check(); err != nil {
				return shellResult{}, fmt.Errorf("before iosxe apply: %w", err)
			}
		}

		return run(script)
	})
}

type scriptRunner func(string, func() error) (shellResult, error)

func runScripts(cfg Config, candidate string, logger *slog.Logger, run scriptRunner) error {
	want, err := targetState(cfg, candidate)
	if err != nil {
		return err
	}
	before, err := run(showScript, nil)
	if err != nil {
		return fmt.Errorf("iosxe ssh preflight: %w", err)
	}
	if cliRejected(before.stderr) {
		return fmt.Errorf("iosxe preflight: %w", ErrApplyRejected)
	}
	current, err := runningState(cfg, before.stdout)
	if err != nil {
		return fmt.Errorf("iosxe preflight: %w", err)
	}
	applied, err := run(buildApplyScript(cfg, candidate, current, want), cfg.BeforeApply)
	if err != nil {
		return fmt.Errorf("iosxe ssh apply: %w", err)
	}
	if cliRejected(applied.stdout) || cliRejected(applied.stderr) {
		return ErrApplyRejected
	}
	out, err := run(showScript, nil)
	if err != nil {
		return fmt.Errorf("iosxe ssh postcheck: %w", err)
	}
	if cliRejected(out.stderr) {
		return ErrApplyRejected
	}
	if err = VerifyApplyOutput(cfg, want, out.stdout); err != nil {
		return err
	}
	logger.Info("iosxe apply postcheck passed",
		slog.String("host", cfg.SSHHost),
		slog.String("prefix_list", cfg.PrefixList),
		slog.String("route_map", cfg.RouteMap),
		slog.Bool("save_config", cfg.SaveConfig))
	if !cfg.SaveConfig {
		return nil
	}

	out, err = run("terminal length 0\nwrite memory\nexit\n", nil)
	if err != nil {
		return fmt.Errorf("iosxe ssh save: %w", err)
	}

	if cliRejected(out.stderr) {
		return ErrSaveRejected
	}

	return VerifySaveOutput(out.stdout)
}

func runSSHScript(ctx context.Context, cfg Config, script string, check func() error) (shellResult, error) {
	timeout := cfg.SSHTimeout
	if timeout <= 0 {
		timeout = DefaultSSHTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client, err := dialSSH(runCtx, cfg, timeout)
	if err != nil {
		return shellResult{}, err
	}

	return runSession(runCtx, client, script, maxOutputBytes, check)
}

func runSession(
	ctx context.Context,
	client *ssh.Client,
	script string,
	limit int,
	check func() error,
) (shellResult, error) {
	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	// Close the transport even if the server never acknowledges channel open, PTY or shell.
	closed := make(chan struct{})
	stop := context.AfterFunc(runCtx, func() {
		fsio.CloseQuietly(client)
		close(closed)
	})
	out := newShellOutput(limit, cancel)
	err := executeShell(client, script, out, check)
	if stop() {
		fsio.CloseQuietly(client)
	} else {
		<-closed
	}
	if cause := context.Cause(runCtx); cause != nil {
		return shellResult{}, fmt.Errorf("ssh script canceled: %w", cause)
	}
	if err != nil {
		return shellResult{}, err
	}

	return out.result(), nil
}

func executeShell(client *ssh.Client, script string, out *shellOutput, check func() error) error {
	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("new ssh session: %w", err)
	}
	defer fsio.CloseQuietly(session)

	out.attach(session)
	if err = session.RequestPty("vt100", iosxePTYHeight, iosxePTYWidth, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		return fmt.Errorf("request pty: %w", err)
	}
	if check != nil {
		if err = check(); err != nil {
			return fmt.Errorf("before iosxe apply: %w", err)
		}
	}
	session.Stdin = strings.NewReader(script)
	if err = session.Shell(); err != nil {
		return fmt.Errorf("start shell: %w", err)
	}
	if err = session.Wait(); err != nil {
		return fmt.Errorf("ssh script failed: %w", err)
	}

	return nil
}

func dialSSH(ctx context.Context, cfg Config, timeout time.Duration) (*ssh.Client, error) {
	key, err := fsio.ReadRegularBounded(cfg.SSHKeyFile, maxSSHKeyBytes, true)
	if err != nil {
		return nil, fmt.Errorf("read ssh key: %w", err)
	}
	defer clear(key)

	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("parse ssh key: %w", err)
	}
	hostKeyCallback, err := knownhosts.New(cfg.KnownHostsFile)
	if err != nil {
		return nil, fmt.Errorf("load known_hosts: %w", err)
	}
	port := cfg.SSHPort
	if port <= 0 {
		port = DefaultSSHPort
	}
	addr := net.JoinHostPort(cfg.SSHHost, strconv.Itoa(port))
	clientCfg := &ssh.ClientConfig{
		User:            cfg.SSHUser,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hostKeyCallback,
		Timeout:         timeout,
	}
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial ssh: %w", err)
	}
	closed := make(chan struct{})
	stopClose := context.AfterFunc(ctx, func() {
		fsio.CloseQuietly(conn)
		close(closed)
	})
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, clientCfg)
	if !stopClose() {
		<-closed
		if sshConn != nil {
			fsio.CloseQuietly(sshConn)
		}

		return nil, fmt.Errorf("ssh handshake canceled: %w", ctx.Err())
	}
	if err != nil {
		fsio.CloseQuietly(conn)

		return nil, fmt.Errorf("ssh handshake: %w", err)
	}

	return ssh.NewClient(sshConn, chans, reqs), nil
}

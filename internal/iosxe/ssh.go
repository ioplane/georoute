package iosxe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/fsio"
)

const (
	iosxePTYHeight = 2000
	iosxePTYWidth  = 512
	maxSSHKeyBytes = 64 << 10
	maxOutputBytes = 8 << 20
)

var (
	// ErrRevertUnsupported reports missing archive or rollback support.
	ErrRevertUnsupported = errors.New("iosxe archive or revert timer not supported")
	// ErrRevertTimerBusy reports a missing idle confirmation.
	ErrRevertTimerBusy = errors.New("iosxe rollback timer already active")
	// ErrConfirmUncertain reports an unconfirmed transaction.
	ErrConfirmUncertain = errors.New("iosxe configure confirm failed or timed out")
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
	if cfg.effectiveFamily() != cover.FamilyIPv4 {
		return ErrUnsupportedFamily
	}
	if err := cfg.validateTimer(); err != nil {
		return err
	}
	session := applySession{cfg: cfg, candidate: candidate, logger: logger, now: time.Now}

	return session.execute(ctx)
}

func (s *applySession) run(ctx context.Context, script string, check func() error) (shellResult, error) {
	if s.cfg.Exchange == nil {
		return runSSHScript(ctx, s.cfg, script, check)
	}
	if check != nil {
		if err := check(); err != nil {
			return shellResult{}, fmt.Errorf("before iosxe command: %w", err)
		}
	}
	stdout, stderr, err := s.cfg.Exchange(ctx, script)
	return shellResult{stdout: stdout, stderr: stderr}, err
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
	if script == confirmScript && check != nil {
		return sendConfirm(session, check)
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

// Check the deadline after the shell handshake, immediately before writing confirm.
func sendConfirm(session *ssh.Session, check func() error) error {
	input, err := session.StdinPipe()
	if err != nil {
		return fmt.Errorf("open confirm input: %w", err)
	}
	if err = session.Shell(); err != nil {
		return fmt.Errorf("start confirm shell: %w", err)
	}
	if err = check(); err != nil {
		return fmt.Errorf("before iosxe confirm: %w", err)
	}
	if _, err = io.WriteString(input, confirmScript); err != nil {
		return fmt.Errorf("write confirm: %w", err)
	}
	// The peer may close the channel after reading exit, before we send EOF.
	if err = input.Close(); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("close confirm input: %w", err)
	}
	if err = session.Wait(); err != nil {
		return fmt.Errorf("wait for confirm: %w", err)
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

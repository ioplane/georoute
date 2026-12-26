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

	"github.com/ioplane/georoute/internal/fsio"
)

const (
	iosxePTYHeight = 2000
	iosxePTYWidth  = 80
	maxSSHKeyBytes = 64 << 10
	limitErrorBody = 4096
)

var (
	// ErrApplyRejected reports a `% Invalid`, `% Ambiguous`, `% Authorization`, or `Failed` CLI error.
	ErrApplyRejected = errors.New("iosxe apply rejected")
	// ErrPostcheckFailed reports missing prefix-list, route-map, or BGP redistribute-static state after apply.
	ErrPostcheckFailed = errors.New("iosxe postcheck failed")
	// ErrSaveRejected reports a failed or unconfirmed `write memory` invocation.
	ErrSaveRejected = errors.New("iosxe save rejected")
)

type lockedBuffer struct {
	buf bytes.Buffer
	mu  sync.Mutex
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	n, err := b.buf.Write(p)
	if err != nil {
		return n, fmt.Errorf("buffer write: %w", err)
	}

	return n, nil
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}

// ApplyOverSSH pushes candidate to an IOS XE router over host-key-verified SSH,
// verifies active postcheck state, and optionally runs `write memory`.
func ApplyOverSSH(ctx context.Context, cfg Config, candidate string, logger *slog.Logger) error {
	script := BuildApplyScript(cfg, candidate)
	out, err := runSSHScript(ctx, cfg, script)
	if err != nil {
		return fmt.Errorf("iosxe ssh apply: %w", err)
	}
	if err = VerifyApplyOutput(cfg, out); err != nil {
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

	out, err = runSSHScript(ctx, cfg, "terminal length 0\nwrite memory\nexit\n")
	if err != nil {
		return fmt.Errorf("iosxe ssh save: %w", err)
	}

	return VerifySaveOutput(out)
}

// BuildApplyScript builds the interactive IOS XE `configure terminal` + `show` verification script.
func BuildApplyScript(cfg Config, candidate string) string {
	commands := []string{
		"terminal length 0",
		"configure terminal",
	}
	commands = append(commands, strings.Split(strings.TrimSpace(candidate), "\n")...)
	commands = append(commands,
		"end",
		"show ip prefix-list "+cfg.PrefixList,
		"show route-map "+cfg.RouteMap,
	)
	if cfg.VRFLeakRouteMap != "" {
		commands = append(commands, "show route-map "+cfg.VRFLeakRouteMap)
	}
	if cfg.StaticRouteMap != "" {
		commands = append(commands, "show route-map "+cfg.StaticRouteMap)
	}
	if cfg.BGPAS != "" {
		commands = append(commands, "show running-config | section ^router bgp")
	}
	commands = append(commands, "exit")

	return strings.Join(commands, "\n") + "\n"
}

// VerifyApplyOutput fails closed on IOS XE CLI error markers or missing postcheck objects.
func VerifyApplyOutput(cfg Config, out string) error {
	rejections := []string{"% Invalid", "% Ambiguous", "% Incomplete", "% Authorization", "% Permission", "Failed"}
	for _, marker := range rejections {
		if strings.Contains(out, marker) {
			return fmt.Errorf("%w: marker=%q output=%s", ErrApplyRejected, marker, TrimCommandOutput(out))
		}
	}

	stateOut := StripEchoedShowLines(out)
	if !strings.Contains(stateOut, "ip prefix-list "+cfg.PrefixList) || !strings.Contains(stateOut, "permit") {
		return fmt.Errorf("%w: missing active prefix-list %q in output=%s",
			ErrPostcheckFailed, cfg.PrefixList, TrimCommandOutput(out))
	}
	requiredRouteMaps := []string{cfg.RouteMap}
	if cfg.VRFLeakRouteMap != "" {
		requiredRouteMaps = append(requiredRouteMaps, cfg.VRFLeakRouteMap)
	}
	if cfg.StaticRouteMap != "" {
		requiredRouteMaps = append(requiredRouteMaps, cfg.StaticRouteMap)
	}
	for _, rm := range requiredRouteMaps {
		if !strings.Contains(stateOut, "route-map "+rm) {
			return fmt.Errorf("%w: missing active route-map %q in output=%s",
				ErrPostcheckFailed, rm, TrimCommandOutput(out))
		}
	}
	if cfg.BGPAS != "" && !strings.Contains(stateOut, "redistribute static route-map") {
		return fmt.Errorf("%w: missing %q in output=%s",
			ErrPostcheckFailed, "redistribute static route-map", TrimCommandOutput(out))
	}

	return nil
}

// VerifySaveOutput confirms `write memory` succeeded without CLI errors.
func VerifySaveOutput(out string) error {
	for _, marker := range []string{"% Invalid", "% Ambiguous", "% Incomplete", "% Error", "Failed"} {
		if strings.Contains(out, marker) {
			return fmt.Errorf("%w: %s", ErrSaveRejected, TrimCommandOutput(out))
		}
	}
	if !strings.Contains(out, "[OK]") && !strings.Contains(out, "Building configuration") {
		return fmt.Errorf("%w: missing save confirmation in output=%s", ErrSaveRejected, TrimCommandOutput(out))
	}

	return nil
}

// StripEchoedShowLines removes echoed prompt `show ...` commands before postcheck matching.
func StripEchoedShowLines(out string) string {
	var clean []string
	for raw := range strings.SplitSeq(out, "\n") {
		line := strings.TrimSpace(raw)
		if idx := strings.IndexAny(line, "#>"); idx >= 0 {
			afterPrompt := strings.TrimSpace(line[idx+1:])
			if strings.HasPrefix(afterPrompt, "show ") || afterPrompt == "end" || afterPrompt == "exit" {
				continue
			}
		}
		if strings.HasPrefix(line, "show ") {
			continue
		}
		clean = append(clean, raw)
	}

	return strings.Join(clean, "\n")
}

func runSSHScript(ctx context.Context, cfg Config, script string) (string, error) {
	timeout := cfg.SSHTimeout
	if timeout <= 0 {
		timeout = DefaultSSHTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client, err := dialSSH(runCtx, cfg, timeout)
	if err != nil {
		return "", err
	}
	defer fsio.CloseQuietly(client)

	session, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("new ssh session: %w", err)
	}
	defer fsio.CloseQuietly(session)

	out, waitCh, err := startShell(session, script)
	if err != nil {
		return "", err
	}

	select {
	case <-runCtx.Done():
		fsio.CloseQuietly(session)
		fsio.CloseQuietly(client)
		if drainErr := <-waitCh; drainErr != nil {
			slog.Debug("ssh wait after timeout", slog.String("err", drainErr.Error()))
		}

		return out.String(), fmt.Errorf("ssh script timeout: %w", runCtx.Err())
	case err = <-waitCh:
		if err != nil {
			return out.String(), fmt.Errorf("ssh script failed: %w output=%s", err, TrimCommandOutput(out.String()))
		}

		return out.String(), nil
	}
}

func startShell(session *ssh.Session, script string) (*lockedBuffer, <-chan error, error) {
	out := &lockedBuffer{}
	session.Stdout = out
	session.Stderr = out
	if err := session.RequestPty("vt100", iosxePTYHeight, iosxePTYWidth, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		return nil, nil, fmt.Errorf("request pty: %w", err)
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		return nil, nil, fmt.Errorf("stdin pipe: %w", err)
	}
	if err := session.Shell(); err != nil {
		return nil, nil, fmt.Errorf("start shell: %w", err)
	}

	waitCh := make(chan error, 1)
	go func() {
		_, writeErr := io.WriteString(stdin, script)
		closeErr := stdin.Close()
		if writeErr != nil {
			waitCh <- writeErr

			return
		}
		if closeErr != nil {
			waitCh <- closeErr

			return
		}
		waitCh <- session.Wait()
	}()

	return out, waitCh, nil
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
	stopClose := context.AfterFunc(ctx, func() {
		fsio.CloseQuietly(conn)
	})
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, clientCfg)
	if !stopClose() {
		if sshConn != nil {
			fsio.CloseQuietly(sshConn)
		}
		fsio.CloseQuietly(conn)

		return nil, fmt.Errorf("ssh handshake canceled: %w", ctx.Err())
	}
	if err != nil {
		fsio.CloseQuietly(conn)

		return nil, fmt.Errorf("ssh handshake: %w", err)
	}

	return ssh.NewClient(sshConn, chans, reqs), nil
}

// TrimCommandOutput redacts password/secret lines and caps error excerpts to 4096 bytes.
func TrimCommandOutput(out string) string {
	var clean []string
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		lower := strings.ToLower(line)
		if strings.Contains(lower, "password ") || strings.Contains(lower, "secret ") {
			clean = append(clean, "[REDACTED-SECRET-LINE]")

			continue
		}
		clean = append(clean, line)
	}
	redacted := strings.Join(clean, "\n")
	if len(redacted) <= limitErrorBody {
		return redacted
	}

	return redacted[:limitErrorBody]
}

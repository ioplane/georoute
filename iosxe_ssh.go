package main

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
)

const (
	iosxePTYHeight = 2000
	iosxePTYWidth  = 80
	maxSSHKeyBytes = 64 << 10
)

var (
	errIOSXEApplyRejected   = errors.New("iosxe apply rejected")
	errIOSXEPostcheckFailed = errors.New("iosxe postcheck failed")
	errIOSXESaveRejected    = errors.New("iosxe save rejected")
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

func applyIOSXEOverSSH(ctx context.Context, f cliFlags, candidate string, logger *slog.Logger) error {
	script := buildIOSXEApplyScript(f, candidate)
	out, err := runIOSXESSHScript(ctx, f, script)
	if err != nil {
		return fmt.Errorf("iosxe ssh apply: %w", err)
	}
	err = verifyIOSXEApplyOutput(f, out)
	if err != nil {
		return err
	}
	logger.Info("iosxe apply postcheck passed",
		slog.String("host", f.iosxeSSHHost),
		slog.String("prefix_list", f.iosxePrefixList),
		slog.String("route_map", f.iosxeRouteMap),
		slog.Bool("save_config", f.iosxeSaveConfig))
	if !f.iosxeSaveConfig {
		return nil
	}

	out, err = runIOSXESSHScript(ctx, f, "terminal length 0\nwrite memory\nexit\n")
	if err != nil {
		return fmt.Errorf("iosxe ssh save: %w", err)
	}

	return verifyIOSXESaveOutput(out)
}

func buildIOSXEApplyScript(f cliFlags, candidate string) string {
	commands := []string{
		"terminal length 0",
		"configure terminal",
	}
	commands = append(commands, strings.Split(strings.TrimSpace(candidate), "\n")...)
	commands = append(commands,
		"end",
		"show ip prefix-list "+f.iosxePrefixList,
		"show route-map "+f.iosxeRouteMap,
	)
	if f.iosxeVRFLeakRouteMap != "" {
		commands = append(commands, "show route-map "+f.iosxeVRFLeakRouteMap)
	}
	if f.iosxeStaticRouteMap != "" {
		commands = append(commands, "show route-map "+f.iosxeStaticRouteMap)
	}
	if f.iosxeBGPAS != "" {
		commands = append(commands, "show running-config | section ^router bgp")
	}
	commands = append(commands, "exit")

	return strings.Join(commands, "\n") + "\n"
}

func verifyIOSXEApplyOutput(f cliFlags, out string) error {
	rejections := []string{"% Invalid", "% Ambiguous", "% Incomplete", "% Authorization", "% Permission", "Failed"}
	for _, marker := range rejections {
		if strings.Contains(out, marker) {
			return fmt.Errorf("%w: marker=%q output=%s", errIOSXEApplyRejected, marker, trimCommandOutput(out))
		}
	}

	stateOut := stripEchoedShowLines(out)
	if !strings.Contains(stateOut, "ip prefix-list "+f.iosxePrefixList) || !strings.Contains(stateOut, "permit") {
		return fmt.Errorf("%w: missing active prefix-list %q in output=%s",
			errIOSXEPostcheckFailed, f.iosxePrefixList, trimCommandOutput(out))
	}
	requiredRouteMaps := []string{f.iosxeRouteMap}
	if f.iosxeVRFLeakRouteMap != "" {
		requiredRouteMaps = append(requiredRouteMaps, f.iosxeVRFLeakRouteMap)
	}
	if f.iosxeStaticRouteMap != "" {
		requiredRouteMaps = append(requiredRouteMaps, f.iosxeStaticRouteMap)
	}
	for _, rm := range requiredRouteMaps {
		if !strings.Contains(stateOut, "route-map "+rm) {
			return fmt.Errorf("%w: missing active route-map %q in output=%s",
				errIOSXEPostcheckFailed, rm, trimCommandOutput(out))
		}
	}
	if f.iosxeBGPAS != "" && !strings.Contains(stateOut, "redistribute static route-map") {
		return fmt.Errorf("%w: missing %q in output=%s",
			errIOSXEPostcheckFailed, "redistribute static route-map", trimCommandOutput(out))
	}

	return nil
}

func verifyIOSXESaveOutput(out string) error {
	for _, marker := range []string{"% Invalid", "% Ambiguous", "% Incomplete", "% Error", "Failed"} {
		if strings.Contains(out, marker) {
			return fmt.Errorf("%w: %s", errIOSXESaveRejected, trimCommandOutput(out))
		}
	}
	if !strings.Contains(out, "[OK]") && !strings.Contains(out, "Building configuration") {
		return fmt.Errorf("%w: missing save confirmation in output=%s", errIOSXESaveRejected, trimCommandOutput(out))
	}

	return nil
}

func stripEchoedShowLines(out string) string {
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

func runIOSXESSHScript(ctx context.Context, f cliFlags, script string) (string, error) {
	timeout := f.iosxeSSHTimeout
	if timeout <= 0 {
		timeout = defaultIOSXESSHTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client, err := dialIOSXESSH(runCtx, f, timeout)
	if err != nil {
		return "", err
	}
	defer closeBestEffort(client)

	session, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("new ssh session: %w", err)
	}
	defer closeBestEffort(session)

	out, waitCh, err := startIOSXEShell(session, script)
	if err != nil {
		return "", err
	}

	select {
	case <-runCtx.Done():
		closeBestEffort(session)
		closeBestEffort(client)
		if drainErr := <-waitCh; drainErr != nil {
			slog.Debug("ssh wait after timeout", slog.String("err", drainErr.Error()))
		}

		return out.String(), fmt.Errorf("ssh script timeout: %w", runCtx.Err())
	case err = <-waitCh:
		if err != nil {
			return out.String(), fmt.Errorf("ssh script failed: %w output=%s", err, trimCommandOutput(out.String()))
		}

		return out.String(), nil
	}
}

func startIOSXEShell(session *ssh.Session, script string) (*lockedBuffer, <-chan error, error) {
	out := &lockedBuffer{}
	session.Stdout = out
	session.Stderr = out
	err := session.RequestPty("vt100", iosxePTYHeight, iosxePTYWidth, ssh.TerminalModes{ssh.ECHO: 0})
	if err != nil {
		return nil, nil, fmt.Errorf("request pty: %w", err)
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		return nil, nil, fmt.Errorf("stdin pipe: %w", err)
	}
	err = session.Shell()
	if err != nil {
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

func dialIOSXESSH(ctx context.Context, f cliFlags, timeout time.Duration) (*ssh.Client, error) {
	key, err := readArtifact(f.iosxeSSHKeyFile, maxSSHKeyBytes, true)
	if err != nil {
		return nil, fmt.Errorf("read ssh key: %w", err)
	}
	defer clear(key)

	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("parse ssh key: %w", err)
	}
	hostKeyCallback, err := knownhosts.New(f.iosxeKnownHostsFile)
	if err != nil {
		return nil, fmt.Errorf("load known_hosts: %w", err)
	}
	port := f.iosxeSSHPort
	if port <= 0 {
		port = defaultIOSXESSHPort
	}
	addr := net.JoinHostPort(f.iosxeSSHHost, strconv.Itoa(port))
	config := &ssh.ClientConfig{
		User:            f.iosxeSSHUser,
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
		closeBestEffort(conn)
	})
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, config)
	if !stopClose() {
		if sshConn != nil {
			closeBestEffort(sshConn)
		}
		closeBestEffort(conn)

		return nil, fmt.Errorf("ssh handshake canceled: %w", ctx.Err())
	}
	if err != nil {
		closeBestEffort(conn)

		return nil, fmt.Errorf("ssh handshake: %w", err)
	}

	return ssh.NewClient(sshConn, chans, reqs), nil
}

func trimCommandOutput(out string) string {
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

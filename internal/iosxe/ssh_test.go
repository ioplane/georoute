package iosxe

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestLockedBufferLimit(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	out := newShellOutput(4, cancel)
	if n, err := out.stdout.Write([]byte("abc")); n != 3 || err != nil {
		t.Fatalf("initial write = %d, %v", n, err)
	}
	if n, err := out.stderr.Write([]byte("d")); n != 1 || err != nil {
		t.Fatalf("exact limit = %d, %v", n, err)
	}
	if n, err := out.stdout.Write([]byte("e")); n != 0 || !errors.Is(err, ErrOutputTruncated) {
		t.Fatalf("overflow = %d, %v", n, err)
	}
	if !errors.Is(context.Cause(ctx), ErrOutputTruncated) || out.result() != (shellResult{stdout: "abc", stderr: "d"}) {
		t.Fatalf("cause = %v, output = %q", context.Cause(ctx), out.result())
	}
}

func TestSSHInterleavedDiagnosticStopsSave(t *testing.T) {
	t.Parallel()
	cfg := dialogueConfig()
	candidate := mustRender(t, cfg, []netip.Prefix{mustPrefix(t, "203.0.113.0/24")})
	d := dialogue{before: snapshot(""), after: snapshot(candidate)}
	_, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	out := newShellOutput(maxOutputBytes, cancel)
	session := new(ssh.Session)
	out.attach(session)
	for _, part := range []struct {
		stream io.Writer
		data   string
	}{
		{session.Stdout, "edge(config)#end"},
		{session.Stderr, "% Invalid input\r\n"},
		{session.Stdout, "\r\nedge#exit\r\n"},
	} {
		if _, err := io.WriteString(part.stream, part.data); err != nil {
			t.Fatal(err)
		}
	}
	err := applyScripts(cfg, candidate, slog.Default(), d.withReply(2, out.result()))
	if !errors.Is(err, ErrApplyRejected) || len(d.commands) != 2 ||
		strings.Contains(strings.Join(d.commands, ""), "write memory") {
		t.Fatalf("error = %v, commands = %q", err, d.commands)
	}
}

func (d *dialogue) withReply(phase int, result shellResult) func(string) (shellResult, error) {
	return func(script string) (shellResult, error) {
		reply, err := d.run(script)
		if err == nil && len(d.commands) == phase {
			return result, nil
		}

		return reply, err
	}
}

func TestSSHSaveRejectsEarlyStderrConfirmation(t *testing.T) {
	t.Parallel()
	cfg := dialogueConfig()
	candidate := mustRender(t, cfg, []netip.Prefix{mustPrefix(t, "203.0.113.0/24")})
	d := dialogue{before: snapshot(""), after: snapshot(candidate)}
	_, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	out := newShellOutput(maxOutputBytes, cancel)
	session := new(ssh.Session)
	out.attach(session)
	if _, err := io.WriteString(session.Stderr, "[OK]\r\n"); err != nil {
		t.Fatal(err)
	}
	const response = "edge#write memory\r\nBuilding configuration...\r\nedge#exit\r\n"
	if _, err := io.WriteString(session.Stdout, response); err != nil {
		t.Fatal(err)
	}
	err := applyScripts(cfg, candidate, slog.Default(), d.withReply(4, out.result()))
	if !errors.Is(err, ErrSaveRejected) || len(d.commands) != 4 {
		t.Fatalf("error = %v, commands = %q", err, d.commands)
	}
}

func TestSSHStderrCannotValidateReply(t *testing.T) {
	t.Parallel()
	cfg := dialogueConfig()
	candidate := mustRender(t, cfg, []netip.Prefix{mustPrefix(t, "203.0.113.0/24")})
	const diagnostic = "% Invalid input\r\n"
	for _, tc := range []struct {
		want  error
		reply shellResult
		phase int
	}{
		{ErrApplyRejected, shellResult{stdout: snapshot(""), stderr: diagnostic}, 1},
		{ErrApplyRejected, shellResult{stdout: snapshot(candidate), stderr: diagnostic}, 3},
		{ErrPostcheckFailed, shellResult{stderr: snapshot(candidate)}, 3},
		{ErrSaveRejected, shellResult{stdout: "[OK]\r\n", stderr: diagnostic}, 4},
	} {
		d := dialogue{before: snapshot(""), after: snapshot(candidate), saved: "[OK]\r\n"}
		err := applyScripts(cfg, candidate, slog.Default(), d.withReply(tc.phase, tc.reply))
		if !errors.Is(err, tc.want) || len(d.commands) != tc.phase {
			t.Errorf("phase %d: error = %v, want %v, commands = %q", tc.phase, err, tc.want, d.commands)
		}
	}
}

// The transport withholds the selected reply or the exit status until the client closes it.
type stalledConn struct {
	ssh.Conn

	requests  chan *ssh.Request
	inputDone chan struct{}
	stage     string
	stdin     strings.Builder
	stdout    strings.Reader
	pty       bool
}

func (c *stalledConn) OpenChannel(name string, _ []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	if name == c.stage {
		<-c.requests

		return nil, nil, io.ErrClosedPipe
	}

	return &stalledChannel{conn: c}, c.requests, nil
}

func (c *stalledConn) Close() error {
	close(c.requests)

	return nil
}

type stalledChannel struct {
	conn *stalledConn
}

func (ch *stalledChannel) SendRequest(name string, _ bool, _ []byte) (bool, error) {
	if name == "pty-req" {
		ch.conn.pty = true
	}
	if name == ch.conn.stage {
		<-ch.conn.requests

		return false, io.ErrClosedPipe
	}

	return true, nil
}

func (ch *stalledChannel) Read(p []byte) (int, error) {
	// The device replies only after receiving the complete script.
	if ch.conn.inputDone != nil {
		select {
		case <-ch.conn.inputDone:
		case <-ch.conn.requests:
			return 0, io.ErrClosedPipe
		}
	}

	return ch.conn.stdout.Read(p)
}

func (ch *stalledChannel) Write(p []byte) (int, error) { return ch.conn.stdin.Write(p) }

func (ch *stalledChannel) Stderr() io.ReadWriter { return new(bytes.Buffer) }

func (ch *stalledChannel) CloseWrite() error {
	if ch.conn.inputDone != nil {
		close(ch.conn.inputDone)
	}

	return nil
}

func (ch *stalledChannel) Close() error { return nil }

func TestSSHPostcheckOverflowStopsSave(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		cfg := dialogueConfig()
		candidate := mustRender(t, cfg, []netip.Prefix{mustPrefix(t, "203.0.113.0/24")})
		d := dialogue{before: snapshot("")}
		conn := &stalledConn{requests: make(chan *ssh.Request), inputDone: make(chan struct{})}
		response := snapshot(candidate)
		conn.stdout.Reset(response + "!")
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		run := func(script string) (shellResult, error) {
			reply, err := d.run(script)
			if err != nil || len(d.commands) != 3 {
				return reply, err
			}

			return runSession(ctx, &ssh.Client{Conn: conn}, script, len(response), nil)
		}
		err := applyScripts(cfg, candidate, slog.Default(), run)
		if !errors.Is(err, ErrOutputTruncated) || ctx.Err() != nil {
			t.Fatalf("error = %v, deadline = %v", err, ctx.Err())
		}
		select {
		case <-conn.requests:
		default:
			t.Fatal("SSH transport still open after overflow")
		}
		if len(d.commands) != 3 || conn.stdin.String() != showScript ||
			strings.Contains(strings.Join(d.commands, ""), "write memory") {
			t.Fatalf("commands = %q, SSH input = %q", d.commands, conn.stdin.String())
		}
	})
}

func TestSessionRejectsConflictBeforeSendingConfig(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		conn := &stalledConn{requests: make(chan *ssh.Request)}
		client := &ssh.Client{Conn: conn}
		check := func() error {
			if !conn.pty {
				t.Fatal("checked state before PTY setup")
			}

			return ErrApplyRejected
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, err := runSession(ctx, client, "configure terminal\n", maxOutputBytes, check)
		if !errors.Is(err, ErrApplyRejected) || conn.stdin.Len() != 0 {
			t.Fatalf("expected rejection before shell input: %v, sent %q", err, conn.stdin.String())
		}
	})
}

func TestSessionInitializationDeadline(t *testing.T) {
	t.Parallel()
	for _, stage := range []string{"session", "pty-req", "shell"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				conn := &stalledConn{stage: stage, requests: make(chan *ssh.Request)}
				client := &ssh.Client{Conn: conn}
				start := time.Now()
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				out, err := runSession(ctx, client, showScript, maxOutputBytes, nil)
				if !errors.Is(err, context.DeadlineExceeded) || out != (shellResult{}) || time.Since(start) != time.Second {
					t.Fatalf("elapsed = %v, output = %q, error = %v", time.Since(start), out, err)
				}
			})
		})
	}
}

func TestConfirmDeadlineAfterShell(t *testing.T) {
	t.Parallel()
	conn := &stalledConn{requests: make(chan *ssh.Request)}
	client := &ssh.Client{Conn: conn}
	_, err := runSession(t.Context(), client, confirmScript, maxOutputBytes, func() error { return context.DeadlineExceeded })
	if !errors.Is(err, context.DeadlineExceeded) || conn.stdin.Len() != 0 {
		t.Fatalf("deadline error=%v input=%q", err, conn.stdin.String())
	}
}

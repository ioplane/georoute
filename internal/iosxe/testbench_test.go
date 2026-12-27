package iosxe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/ioplane/georoute/internal/fsio"
)

const invalidInput = "% Invalid input detected at '^' marker.\n"

type sshFault struct {
	cancelHandshake context.CancelFunc
	beforeConfirm   func()
	diagnostic      string
	omit            string
	saveReply       string
	dropAfter       string
	stallAfter      string
	reject          string
	status          uint32
	stderr          bool
	burst           bool
}

//nolint:govet // RFC 4254 fixes the wire order of the PTY fields.
type ptyRequest struct {
	Term                             string
	Columns, Rows, WidthPx, HeightPx uint32
	Modes                            string
}

// One connection per script, in wire order. Inspect the transcript only after stop.
type testRouter struct {
	now           func() time.Time
	expires       time.Time
	pending       []string
	startupConfig []string
	ptys          []ptyRequest
	faults        map[int]sshFault
	listener      net.Listener
	active        net.Conn
	server        ssh.ServerConfig
	scripts       []string
	running       []string
	sessions      int
	mu            sync.Mutex
	workers       sync.WaitGroup
	stopped       bool
}

func routerKey(t *testing.T) (ssh.Signer, ed25519.PrivateKey) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer, key
}

func writeClientKey(t *testing.T, path string, key ed25519.PrivateKey) {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeHostKey(t *testing.T, cfg Config, key ssh.PublicKey) {
	t.Helper()
	address := net.JoinHostPort(cfg.SSHHost, strconv.Itoa(cfg.SSHPort))
	line := knownhosts.Line([]string{address}, key) + "\n"
	if err := os.WriteFile(cfg.KnownHostsFile, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
}

func startRouter(t *testing.T, initial string, faults map[int]sshFault) (*testRouter, Config) {
	t.Helper()
	host, _ := routerKey(t)
	client, key := routerKey(t)
	dir := t.TempDir()
	cfg := dialogueConfig()
	cfg.TargetMode = ModeApply
	cfg.SSHUser = "operator"
	cfg.SSHTimeout = 5 * time.Second
	cfg.SSHKeyFile = filepath.Join(dir, "id_ed25519")
	cfg.KnownHostsFile = filepath.Join(dir, "known_hosts")
	writeClientKey(t, cfg.SSHKeyFile, key)
	var lc net.ListenConfig
	listener, err := lc.Listen(t.Context(), "tcp4", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &testRouter{listener: listener, faults: faults, now: time.Now}
	t.Cleanup(r.stop)
	address, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cfg.SSHHost = address
	cfg.SSHPort, err = strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	writeHostKey(t, cfg, host.PublicKey())
	r.server.AddHostKey(host)
	r.server.PublicKeyCallback = func(meta ssh.ConnMetadata, presented ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() != cfg.SSHUser || !bytes.Equal(presented.Marshal(), client.PublicKey().Marshal()) {
			return nil, errors.New("unexpected SSH identity")
		}
		return &ssh.Permissions{}, nil
	}
	if initial != "" {
		r.running = strings.Split(initial, "\n")
		r.startupConfig = slices.Clone(r.running)
	}
	r.workers.Go(func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				if !errors.Is(acceptErr, net.ErrClosed) {
					t.Errorf("accept: %v", acceptErr)
				}
				return
			}
			r.serve(conn)
		}
	})
	return r, cfg
}

func (r *testRouter) stop() {
	r.mu.Lock()
	r.stopped = true
	fsio.CloseQuietly(r.listener)
	if r.active != nil {
		fsio.CloseQuietly(r.active)
	}
	r.mu.Unlock()
	r.workers.Wait()
}

func (r *testRouter) serve(conn net.Conn) {
	defer fsio.CloseQuietly(conn)
	r.mu.Lock()
	r.expireLocked()
	if r.stopped {
		r.mu.Unlock()
		return
	}
	r.active = conn
	r.mu.Unlock()
	r.sessions++
	fault := r.faults[r.sessions]
	if fault.cancelHandshake != nil {
		if _, err := bufio.NewReader(conn).ReadByte(); err == nil {
			fault.cancelHandshake()
			if _, err = io.Copy(io.Discard, conn); err != nil {
				return
			}
		}
		return
	}
	server, channels, global, err := ssh.NewServerConn(conn, &r.server)
	if err != nil {
		return
	}
	defer fsio.CloseQuietly(server)
	r.workers.Go(func() { ssh.DiscardRequests(global) })
	next, ok := <-channels
	if !ok || next.ChannelType() != "session" {
		return
	}
	if fault.reject == "session" {
		if err = next.Reject(ssh.Prohibited, "session denied"); err != nil {
			return
		}
		return
	}
	channel, requests, err := next.Accept()
	if err != nil {
		return
	}
	defer fsio.CloseQuietly(channel)
	for _, kind := range []string{"pty-req", "shell"} {
		request, open := <-requests
		if !open {
			return
		}
		allow := request.Type == kind && kind != fault.reject
		if allow && kind == "pty-req" {
			var pty ptyRequest
			allow = ssh.Unmarshal(request.Payload, &pty) == nil
			if allow {
				r.ptys = append(r.ptys, pty)
			}
		}
		if err = request.Reply(allow, nil); err != nil || !allow {
			return
		}
	}
	r.scripts = append(r.scripts, "")
	if !r.shell(conn, channel, requests, fault) {
		return
	}
	payload := ssh.Marshal(struct{ Status uint32 }{fault.status})
	if _, err = channel.SendRequest("exit-status", false, payload); err != nil {
		return
	}
	if err = channel.Close(); err == nil {
		ssh.DiscardRequests(requests)
	}
}

func (r *testRouter) shell(conn net.Conn, ch ssh.Channel, requests <-chan *ssh.Request, fault sshFault) bool {
	cli := routerCLI{router: r}
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.expireLocked()
		if cli.ownsTimer && !r.expires.IsZero() {
			r.rollbackLocked()
		}
	}()
	scanner := bufio.NewScanner(ch)
	index := len(r.scripts) - 1
	for scanner.Scan() {
		line := scanner.Text()
		if len(r.scripts[index])+len(line)+1 > maxOutputBytes {
			return false
		}
		r.scripts[index] += line + "\n"
		if line == "exit" || line == "terminal length 0" {
			r.mu.Lock()
			r.expireLocked()
			r.mu.Unlock()
			if line != "exit" {
				continue
			}
			if !cli.configuring {
				cli.ownsTimer = false // A clean exit leaves the timer available to the next session.
			}
			return true
		}
		if fault.burst {
			waitForCancel(conn, ch, requests, true)
			return false
		}
		if line == fault.omit && line != "" {
			continue
		}
		var output string
		var stream io.Writer = ch
		if fault.diagnostic != "" {
			output = fault.diagnostic
			if fault.stderr {
				stream = ch.Stderr()
			}
		} else {
			if line == "configure confirm" && fault.beforeConfirm != nil {
				fault.beforeConfirm()
			}
			output = cli.command(line, fault.saveReply)
		}
		if output != "" {
			if _, err := io.WriteString(stream, output); err != nil {
				return false
			}
		}
		if line == fault.dropAfter && line != "" {
			fsio.CloseQuietly(conn)
			return false
		}
		if line == fault.stallAfter && line != "" {
			waitForCancel(conn, ch, requests, false)
			return false
		}
	}
	return false
}

func waitForCancel(conn net.Conn, ch ssh.Channel, requests <-chan *ssh.Request, burst bool) {
	// Closing the transport also interrupts a blocked burst write.
	timer := time.AfterFunc(5*time.Second, func() { fsio.CloseQuietly(conn) })
	defer timer.Stop()
	if burst {
		if _, err := ch.Write(bytes.Repeat([]byte("x"), maxOutputBytes+1)); err != nil {
			return
		}
	}
	ssh.DiscardRequests(requests)
}

func (r *testRouter) rollbackLocked() {
	r.running = r.pending
	r.pending = nil
	r.expires = time.Time{}
}

func (r *testRouter) expireLocked() {
	if !r.expires.IsZero() && !r.now().Before(r.expires) {
		r.rollbackLocked()
	}
}

type routerCLI struct {
	router      *testRouter
	configuring bool
	ownsTimer   bool
}

func (c *routerCLI) command(line, saveReply string) string {
	const timer = "configure terminal revert timer "
	const section = "show running-config | section"
	r := c.router
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expireLocked()
	if c.ownsTimer && r.expires.IsZero() {
		c.ownsTimer = false
		c.configuring = false
	}
	switch {
	case line == "show running-config":
		return snapshot(strings.Join(r.running, "\n"))
	case strings.HasPrefix(line, section+" "):
		return filteredConfig(r.running, strings.TrimPrefix(line, section+" "))
	case line == "configure terminal" && !c.configuring:
		c.configuring = true
	case strings.HasPrefix(line, timer) && r.expires.IsZero() && !c.configuring:
		minutes, err := strconv.ParseUint(strings.TrimPrefix(line, timer), 10, 16)
		if err != nil || minutes == 0 {
			return invalidInput
		}
		r.pending = slices.Clone(r.running)
		r.expires = r.now().Add(time.Duration(minutes) * time.Minute)
		c.ownsTimer = true
		c.configuring = true
	case line == "end" && c.configuring:
		c.configuring = false
	case line == "configure confirm" && !c.configuring && !r.expires.IsZero():
		r.pending = nil
		r.expires = time.Time{}
		c.ownsTimer = false
	case line == "write memory" && !c.configuring && r.expires.IsZero():
		if saveReply != "" {
			return saveReply
		}
		r.startupConfig = slices.Clone(r.running)
		return "Building configuration...\n[OK]\n"
	case c.configuring:
		reply := mutateConfig(&r.running, line)
		if reply == invalidInput && c.ownsTimer {
			r.rollbackLocked()
			c.ownsTimer = false
			c.configuring = false
		}
		return reply
	default:
		return invalidInput
	}
	return ""
}

func filteredConfig(lines []string, pattern string) string {
	re, err := regexp.Compile(pattern)
	if err != nil || strings.TrimSpace(pattern) == "" {
		return invalidInput
	}
	var selected []string
	include := false
	for _, line := range lines {
		if !strings.HasPrefix(line, " ") {
			include = re.MatchString(line)
		}
		if include {
			selected = append(selected, line)
		}
	}
	out := snapshot(strings.Join(selected, "\n"))
	if !re.MatchString("end") {
		out = strings.Replace(out, "\r\nend\r\n", "\r\n", 1)
	}
	return out
}

func mutateConfig(state *[]string, line string) string {
	switch {
	case strings.HasPrefix(line, "no "+prefixCommand):
		list := strings.TrimPrefix(line, "no ") + " "
		*state = slices.DeleteFunc(*state, func(entry string) bool { return strings.HasPrefix(entry, list) })
	case strings.HasPrefix(line, "no "+routeCommand):
		route := strings.TrimPrefix(line, "no ")
		*state = slices.DeleteFunc(*state, func(entry string) bool { return entry == route })
	case strings.HasPrefix(line, prefixCommand), strings.HasPrefix(line, routeCommand),
		strings.HasPrefix(line, mapCommand), strings.HasPrefix(line, bgpCommand):
		// Re-entering a stanza replaces its indented children in this CLI subset.
		if i := slices.Index(*state, line); i >= 0 {
			end := i + 1
			for end < len(*state) && strings.HasPrefix((*state)[end], " ") {
				end++
			}
			*state = slices.Delete(*state, i, end)
		}
		*state = append(*state, line)
	case strings.HasPrefix(line, " match ip address prefix-list "), line == " address-family ipv4",
		strings.HasPrefix(line, "  redistribute static route-map "), line == " exit-address-family":
		*state = append(*state, line)
	default:
		return invalidInput
	}
	return ""
}

func applyRouter(t *testing.T, cfg Config, cidrs ...string) error {
	t.Helper()
	if cfg.Exchange != nil {
		t.Fatal("expected real SSH transport")
	}
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, cidr := range cidrs {
		prefixes = append(prefixes, mustPrefix(t, cidr))
	}
	return ApplyOverSSH(t.Context(), cfg, mustRender(t, cfg, prefixes), slog.Default())
}

const expectedShow = "terminal length 0\nshow running-config | section ^(ip prefix-list |ip route |route-map |router bgp |end$)\nexit\n"

const testCIDR = "203.0.113.0/24"

func TestRouterApply(t *testing.T) {
	for _, save := range []bool{false, true} {
		t.Run(fmt.Sprintf("save=%t", save), func(t *testing.T) {
			r, cfg := startRouter(t, "", nil)
			cfg.SaveConfig = save
			cfg.SSHTimeout = 0
			if err := applyRouter(t, cfg, testCIDR); err != nil {
				t.Fatal(err)
			}
			r.stop()
			candidate := mustRender(t, cfg, []netip.Prefix{mustPrefix(t, testCIDR)})
			want := []string{expectedShow, "terminal length 0\nconfigure terminal\n" + candidate + "\nend\nexit\n", expectedShow}
			if save {
				want = append(want, "terminal length 0\nwrite memory\nexit\n")
			}
			if len(r.ptys) != len(want) {
				t.Fatalf("PTY requests=%v", r.ptys)
			}
			for _, pty := range r.ptys {
				if pty.Term != "vt100" || pty.Columns != 512 || pty.Rows != 2000 ||
					pty.Modes != string([]byte{ssh.ECHO, 0, 0, 0, 0, 0}) {
					t.Fatalf("unexpected PTY request: %+v", pty)
				}
			}
			if r.sessions != len(want) || !slices.Equal(r.scripts, want) || strings.Join(r.running, "\n") != candidate {
				t.Fatalf("sessions=%d scripts=%q running=%q", r.sessions, r.scripts, r.running)
			}
		})
	}
}

func TestRouterIncremental(t *testing.T) {
	r, cfg := startRouter(t, otherRoute, nil)
	cfg.SaveConfig = false
	for _, cidrs := range [][]string{{testCIDR}, {testCIDR, "198.51.100.0/24"}, {testCIDR}} {
		if err := applyRouter(t, cfg, cidrs...); err != nil {
			t.Fatal(err)
		}
	}
	r.stop()
	want := otherRoute + "\n" + mustRender(t, cfg, []netip.Prefix{mustPrefix(t, testCIDR)})
	if len(r.scripts) != 9 || strings.Join(r.running, "\n") != want {
		t.Fatalf("scripts=%q state=%q", r.scripts, r.running)
	}
	if strings.Contains(r.scripts[4], "no ip ") || !strings.Contains(r.scripts[4], staleLine) ||
		!strings.Contains(r.scripts[7], "no ip prefix-list "+cfg.PrefixList+"\nno ip route 198.51.100.0 ") ||
		strings.Contains(r.scripts[7], "no "+routeLine) {
		t.Fatalf("unexpected diff: %q", r.scripts)
	}
}

func TestRouterPhaseFailures(t *testing.T) {
	for i, phase := range []string{"preflight", "apply", "postcheck", "save"} {
		session := i + 1
		rejection := ErrApplyRejected
		var drop string
		switch phase {
		case "apply":
			drop = permitLine
		case "save":
			drop = "write memory"
			rejection = ErrSaveRejected
		default:
			drop = strings.Split(expectedShow, "\n")[1]
		}
		for _, tc := range []struct {
			name  string
			fault sshFault
		}{
			{"drop", sshFault{dropAfter: drop}},
			{"stdout", sshFault{diagnostic: invalidInput}},
			{"stderr", sshFault{diagnostic: invalidInput, stderr: true}},
			{"exit-status", sshFault{status: 7}},
		} {
			t.Run(phase+"/"+tc.name, func(t *testing.T) {
				r, cfg := startRouter(t, "", map[int]sshFault{session: tc.fault})
				err := applyRouter(t, cfg, testCIDR)
				r.stop()
				if err == nil || r.sessions != session || len(r.scripts) != session || strings.Contains(strings.Join(r.scripts, ""), "write memory") != (session == 4) {
					t.Fatalf("sessions=%d scripts=%q error=%v", r.sessions, r.scripts, err)
				}
				if tc.fault.diagnostic != "" {
					if !errors.Is(err, rejection) {
						t.Fatalf("want %v, got %v", rejection, err)
					}
					return
				}
				if !strings.Contains(err.Error(), "iosxe ssh "+phase+": ssh script failed:") {
					t.Fatal(err)
				}
				if tc.fault.status != 0 {
					var exit *ssh.ExitError
					if !errors.As(err, &exit) || exit.ExitStatus() != 7 {
						t.Fatal(err)
					}
				} else if !strings.HasSuffix(r.scripts[i], drop+"\n") {
					t.Fatalf("unexpected drop: %q", r.scripts[i])
				}
			})
		}
	}
}

func TestRouterStopsOnFailure(t *testing.T) {
	for _, tc := range []struct {
		want    error
		name    string
		fault   sshFault
		session int
		shells  int
	}{
		{ErrApplyRejected, "incomplete", sshFault{diagnostic: "% Incomplete command.\n"}, 2, 2},
		{ErrPostcheckFailed, "drift prefix", sshFault{omit: permitLine}, 2, 3},
		{ErrPostcheckFailed, "drift map", sshFault{omit: "route-map " + iosxeRUStaticRouteMapTest + " permit 10"}, 2, 3},
		{ErrPostcheckFailed, "drift BGP", sshFault{omit: "  redistribute static route-map " + iosxeRUStaticRouteMapTest}, 2, 3},
		{ErrSaveRejected, "unconfirmed", sshFault{saveReply: "Building configuration...\n"}, 4, 4},
		{ErrSaveRejected, "failed", sshFault{saveReply: "[Failed]\n"}, 4, 4},
		{ErrOutputTruncated, "overflow", sshFault{burst: true}, 3, 3},
		{context.DeadlineExceeded, "timeout", sshFault{stallAfter: permitLine}, 2, 2},
		{errors.New("changed before apply"), "hook", sshFault{}, 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, cfg := startRouter(t, "", map[int]sshFault{tc.session: tc.fault})
			if tc.fault.stallAfter != "" {
				cfg.SSHTimeout = time.Second
			}
			if tc.name == "hook" {
				cfg.BeforeApply = func() error { return tc.want }
			}
			err := applyRouter(t, cfg, testCIDR)
			r.stop()
			if !errors.Is(err, tc.want) || len(r.scripts) != tc.shells ||
				strings.Contains(strings.Join(r.scripts, ""), "write memory") != (tc.shells == 4) {
				t.Fatalf("want %v, got %v scripts=%q", tc.want, err, r.scripts)
			}
			if tc.fault.stallAfter != "" && !strings.Contains(err.Error(), "ssh script canceled") {
				t.Fatal(err)
			}
		})
	}
}

func TestRouterHandshakeCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r, cfg := startRouter(t, "", map[int]sshFault{1: {cancelHandshake: cancel}})
	candidate := mustRender(t, cfg, []netip.Prefix{mustPrefix(t, testCIDR)})
	err := ApplyOverSSH(ctx, cfg, candidate, slog.Default())
	r.stop()
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "ssh handshake canceled") || len(r.scripts) != 0 {
		t.Fatal(err)
	}
}

func TestRouterConnectionErrors(t *testing.T) {
	for name, want := range map[string]string{
		"host": "knownhosts: key mismatch", "identity": "unable to authenticate",
		"missing": "read ssh key", "symlink": "read ssh key", "malformed": "parse ssh key",
		"known_hosts": "load known_hosts", "closed": "dial ssh",
		"session": "new ssh session", "pty-req": "request pty", "shell": "start shell",
	} {
		t.Run(name, func(t *testing.T) {
			r, cfg := startRouter(t, "", map[int]sshFault{1: {reject: name}})
			switch name {
			case "host":
				wrong, _ := routerKey(t)
				writeHostKey(t, cfg, wrong.PublicKey())
			case "identity":
				_, wrong := routerKey(t)
				writeClientKey(t, cfg.SSHKeyFile, wrong)
			case "missing":
				cfg.SSHKeyFile += ".missing"
			case "symlink":
				link := cfg.SSHKeyFile + ".link"
				if err := os.Symlink(cfg.SSHKeyFile, link); err != nil {
					t.Fatal(err)
				}
				cfg.SSHKeyFile = link
			case "malformed":
				cfg.SSHKeyFile = cfg.KnownHostsFile
			case "known_hosts":
				cfg.KnownHostsFile += ".missing"
			case "closed":
				r.stop()
			}
			err := applyRouter(t, cfg, testCIDR)
			r.stop()
			if err == nil || !strings.Contains(err.Error(), "iosxe ssh preflight:") || !strings.Contains(err.Error(), want) || len(r.scripts) != 0 {
				t.Fatalf("want %q, got %v scripts=%q", want, err, r.scripts)
			}
		})
	}
}

func TestRouterRevertTimer(t *testing.T) {
	const initial = staleLine + "\n" + staleRoute
	const begin = "configure terminal revert timer 1\nno ip prefix-list " + iosxeRUPrefixListTest + "\n" + permitLine + "\n"
	const staged = staleRoute + "\n" + permitLine
	const inspect = "end\nshow running-config | section ^(ip|end$)\n"
	t.Run("expiry", func(t *testing.T) {
		now := time.Unix(0, 0)
		r, cfg := startRouter(t, initial, map[int]sshFault{1: {beforeConfirm: func() {
			now = now.Add(time.Minute + time.Second)
		}}})
		r.mu.Lock()
		r.now = func() time.Time { return now }
		r.mu.Unlock()
		script := begin + inspect + "configure confirm\nshow running-config\nexit\n"
		out, err := runSSHScript(t.Context(), cfg, script, nil)
		r.stop()
		if err != nil || out.stdout != snapshot(staged)+invalidInput+snapshot(initial) ||
			!r.expires.IsZero() || r.pending != nil || r.sessions != 1 {
			t.Fatalf("expiry: output=%q err=%v sessions=%d expires=%v", out, err, r.sessions, r.expires)
		}
	})
	for _, tc := range []struct {
		name, script, want string
		fault              sshFault
		rejected           bool
	}{
		{"disconnect", begin + "end\nconfigure confirm\n", initial, sshFault{dropAfter: permitLine}, false},
		{"cross-session", begin + inspect + "exit\n", staged, sshFault{}, false},
		{"confirm", begin + inspect + "configure confirm\nexit\n", staged, sshFault{}, false},
		{"syntax", begin + "unknown command\nend\nexit\n", initial, sshFault{}, true},
		{"no transaction", "configure confirm\nexit\n", initial, sshFault{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, cfg := startRouter(t, initial, map[int]sshFault{1: tc.fault})
			out, err := runSSHScript(t.Context(), cfg, tc.script, nil)
			switch {
			case tc.fault.dropAfter != "":
				if err == nil || !strings.Contains(err.Error(), "ssh script failed") {
					t.Fatalf("expected disconnect: %v", err)
				}
			case err != nil || cliRejected(out.stdout) != tc.rejected:
				t.Fatalf("output=%q err=%v", out, err)
			}
			if strings.Contains(tc.script, inspect) && out.stdout != snapshot(staged) {
				t.Fatalf("pending state=%q", out.stdout)
			}
			if tc.name == "cross-session" {
				reply, confirmErr := runSSHScript(t.Context(), cfg, "configure confirm\nwrite memory\nexit\n", nil)
				if confirmErr != nil || reply.stdout != "Building configuration...\n[OK]\n" {
					t.Fatalf("confirm and save: %q err=%v", reply, confirmErr)
				}
			}
			after, err := runSSHScript(t.Context(), cfg, expectedShow, nil)
			r.stop()
			wantScript := tc.script
			if tc.fault.dropAfter != "" {
				wantScript = begin
			}
			wantScripts := []string{wantScript}
			wantStartup := initial
			if tc.name == "cross-session" {
				wantScripts = append(wantScripts, "configure confirm\nwrite memory\nexit\n")
				wantStartup = staged
			}
			if !slices.Equal(r.scripts, append(wantScripts, expectedShow)) || strings.Join(r.startupConfig, "\n") != wantStartup || !r.expires.IsZero() {
				t.Fatalf("scripts=%q startup=%q expires=%v", r.scripts, r.startupConfig, r.expires)
			}
			if err != nil || after.stdout != snapshot(tc.want) || strings.Join(r.running, "\n") != tc.want {
				t.Fatalf("running=%q response=%q err=%v", r.running, after, err)
			}
		})
	}
}

func TestRouterSectionFilter(t *testing.T) {
	const routeMap = "route-map TEST permit 10\n match ip address prefix-list TEST"
	const bgp = "router bgp 64496\n address-family ipv4\n  redistribute static route-map TEST\n exit-address-family"
	r, cfg := startRouter(t, routeMap+"\n"+bgp, nil)
	for pattern, want := range map[string]string{
		"^(route-map |end$)":  snapshot(routeMap),
		"^(router bgp |end$)": snapshot(bgp),
		"[":                   invalidInput,
		"":                    invalidInput,
	} {
		out, err := runSSHScript(t.Context(), cfg, "show running-config | section "+pattern+"\nexit\n", nil)
		if err != nil || out.stdout != want {
			t.Fatalf("section %q: output=%q err=%v", pattern, out, err)
		}
	}
	r.stop()
}

func TestRouterConfigGuards(t *testing.T) {
	r, cfg := startRouter(t, "", nil)
	r.stop()
	cfg.SSHPort = 0
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := dialSSH(ctx, cfg, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled default-port dial: %v", err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.SSHUser = "" },
		func(c *Config) { c.SSHKeyFile = "" },
		func(c *Config) { c.KnownHostsFile = "" },
		func(c *Config) { c.SSHPort = maxTCPPort + 1 },
	} {
		invalid := cfg
		mutate(&invalid)
		if err := Validate(invalid); !errors.Is(err, ErrApplyConfig) {
			t.Fatalf("SSH guard: %v", err)
		}
	}
	cfg.TargetMode = ModeRender
	if err := Validate(cfg); err != nil {
		t.Fatal(err)
	}
	if err := ValidateApplyGuard(cfg, 1); !errors.Is(err, ErrUnsupportedMode) {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.RouteMap = "bad name" },
		func(c *Config) { c.StaticRouteName = "bad name" },
		func(c *Config) { c.StaticNextHop = "2001:db8::1" },
		func(c *Config) { c.BGPAS = "invalid" },
		func(c *Config) { c.RouteMapSeq = c.RouteMapDenySeq },
		func(c *Config) { c.VRFLeakRouteMapSeq = 0 },
	} {
		invalid := cfg
		mutate(&invalid)
		if err := Validate(invalid); !errors.Is(err, ErrConfig) {
			t.Fatalf("syntax guard: %v", err)
		}
	}
	cfg.TargetMode = ""
	if err := Validate(cfg); !errors.Is(err, ErrUnsupportedMode) {
		t.Fatal(err)
	}
}

func TestRouterRenderDefaults(t *testing.T) {
	t.Parallel()
	cfg := dialogueConfig()
	prefixes := []netip.Prefix{mustPrefix(t, testCIDR)}
	if RenderPrefixList(cfg.PrefixList, nil, 0) != "" ||
		RenderPrefixList(cfg.PrefixList, prefixes, 0) != RenderPrefixList(cfg.PrefixList, prefixes, DefaultSeqStep) ||
		RenderRouteMap(cfg.RouteMap, cfg.PrefixList, 0, 0) != RenderRouteMap(cfg.RouteMap, cfg.PrefixList, DefaultRouteMapSeq, DefaultDenySeq) ||
		RenderRouteMapPermit(cfg.VRFLeakRouteMap, cfg.PrefixList, 0) != RenderRouteMapPermit(cfg.VRFLeakRouteMap, cfg.PrefixList, DefaultVRFLeakRouteMapSeq) {
		t.Fatal("unexpected empty list or default sequence")
	}
	mixed := []netip.Prefix{prefixes[0], mustPrefix(t, "2001:db8::/32")}
	if got := RenderStaticRoutes(mixed, cfg.StaticNextHop, cfg.StaticRouteName, cfg.StaticTag); got != routeLine {
		t.Fatalf("routes=%q", got)
	}
}

func TestExchangeHookFailure(t *testing.T) {
	t.Parallel()
	cfg := dialogueConfig()
	candidate := mustRender(t, cfg, []netip.Prefix{mustPrefix(t, testCIDR)})
	calls := 0
	cfg.Exchange = func(_ context.Context, script string) (string, string, error) {
		calls++
		if script != expectedShow {
			t.Fatalf("unexpected script %q", script)
		}
		return snapshot(""), "", nil
	}
	cfg.BeforeApply = func() error { return context.Canceled }
	if err := ApplyOverSSH(t.Context(), cfg, candidate, slog.Default()); !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("error=%v calls=%d", err, calls)
	}
}

func TestApplySessionOrder(t *testing.T) {
	const save = "terminal length 0\nwrite memory\nexit\n"
	for _, tc := range []struct {
		probeErr   error
		confirmErr error
		wantErr    error
		name       string
		omit       string
	}{
		{name: "verified"},
		{name: "probe failed", probeErr: context.Canceled, wantErr: context.Canceled},
		{name: "verify failed", omit: permitLine, wantErr: ErrPostcheckFailed},
		{name: "confirm failed", confirmErr: context.Canceled, wantErr: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, cfg := startRouter(t, "", map[int]sshFault{2: {omit: tc.omit}})
			candidate := mustRender(t, cfg, []netip.Prefix{mustPrefix(t, testCIDR)})
			var steps []string
			session := applySession{
				cfg:       cfg,
				candidate: candidate,
				logger:    slog.Default(),
				run: func(script string, check func() error) (shellResult, error) {
					steps = append(steps, script)

					return runSSHScript(t.Context(), cfg, script, check)
				},
				probe: func() error {
					steps = append(steps, "probe")

					return tc.probeErr
				},
				confirm: func() error {
					steps = append(steps, "confirm")

					return tc.confirmErr
				},
			}
			err := session.execute()
			r.stop()
			want := []string{expectedShow, "probe"}
			if tc.probeErr == nil {
				want = append(want, "terminal length 0\nconfigure terminal\n"+candidate+"\nend\nexit\n", expectedShow)
			}
			if tc.probeErr == nil && tc.omit == "" {
				want = append(want, "confirm")
			}
			if tc.wantErr == nil {
				want = append(want, save)
			}
			if !errors.Is(err, tc.wantErr) || !slices.Equal(steps, want) {
				t.Fatalf("steps=%q error=%v, want %q error=%v", steps, err, want, tc.wantErr)
			}
		})
	}
}

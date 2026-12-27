package frr

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ioplane/georoute/internal/fsio"
)

const (
	kept        = "203.0.113.0/24"
	added       = "192.0.2.0/24"
	removed     = "2001:db8:1::/48"
	newV6       = "2001:db8:2::/48"
	networkMap  = " route-map MARK-RU-EXIT"
	oldV4       = "flush set inet pbr ru_v4\nadd element inet pbr ru_v4 { " + kept + " }\n"
	oldNft      = oldV4 + "flush set inet pbr ru_v6\nadd element inet pbr ru_v6 { " + removed + " }\n"
	divergedNft = oldV4 + "flush set inet pbr ru_v6\nadd element inet pbr ru_v6 { 2001:db8:3::/48 }\n"
	newNft      = "flush set inet pbr ru_v4\nadd element inet pbr ru_v4 { 192.0.2.0/24, 203.0.113.0/24 }\n" +
		"flush set inet pbr ru_v6\nadd element inet pbr ru_v6 { 2001:db8:2::/48 }\n"
)

var (
	errTestNftCheck    = errors.New("nft check failed")
	errTestNftRollback = errors.New("nft restore failed")
)

type fakePlane struct {
	t          *testing.T
	cancel     context.CancelFunc
	routes     map[string]bool
	path       string
	fault      string
	nft        string
	checked    string
	candidate  string
	calls      []string
	batches    []string
	writes     int
	reloads    int
	nftUpdates int
}

func newPlane(t *testing.T, mode, fault string) (*fakePlane, *transaction) {
	t.Helper()
	f := &fakePlane{
		t:      t,
		path:   filepath.Join(t.TempDir(), "frr.conf"),
		fault:  fault,
		nft:    oldNft,
		routes: map[string]bool{kept: true, removed: true},
	}
	if err := os.WriteFile(f.path, []byte(oldConfig), testFilePerm); err != nil {
		t.Fatal(err)
	}
	cfg := testRUConfig(f.path)
	cfg.ReloadMode = mode
	cfg.ReloadOK = true
	cfg.UpdateNft = mode != ReloadModeNone

	return f, &transaction{cfg: cfg, run: f.run, write: f.write}
}

func targetNetworks() networks {
	return networks{
		{netip.MustParsePrefix(added), netip.MustParsePrefix(kept)},
		{netip.MustParsePrefix(newV6)},
	}
}

func (f *fakePlane) checkLock() {
	f.t.Helper()
	lock, err := fsio.AcquireLock(filepath.Join(filepath.Dir(f.path), SharedLockName))
	if err == nil {
		fsio.CloseQuietly(lock)
	}
	if !errors.Is(err, fsio.ErrLocked) {
		f.t.Fatalf("lock not held during %v: %v", f.calls, err)
	}
}

func (f *fakePlane) write(path string, data []byte) error {
	f.checkLock()
	f.writes++
	if f.checked != "" && f.nftUpdates == 0 {
		f.t.Fatal("file mutation before nft")
	}
	if f.nftUpdates == 2 && !slices.Equal(f.calls[len(f.calls)-2:], []string{"ru_v4", "ru_v6"}) {
		f.t.Fatal("file restoration before nft verification")
	}
	if f.fault == "write" {
		return errTestReloadPrimary
	}
	if f.fault == "corrupt backup" && f.writes == 2 {
		data = []byte("corrupt\n")
	}

	return fsio.AtomicWrite(path, data)
}

func (f *fakePlane) running() string {
	var sb strings.Builder
	sb.WriteString("router bgp 64496\n")
	for i, family := range families() {
		sb.WriteString(" " + family + "\n")
		for p := range f.routes {
			if netip.MustParsePrefix(p).Addr().Is4() == (i == ipv4) {
				sb.WriteString("  network " + p + networkMap + "\n")
			}
		}
		sb.WriteString(" exit-address-family\n")
	}
	sb.WriteString("exit\nend\n")

	return sb.String()
}

func nftListing(name, kind, elems string) []byte {
	const listing = `{"nftables":[{"metainfo":{}},{"set":{"family":"inet","table":"pbr",` +
		`"name":%q,"type":%q,"flags":["interval"],"elem":[%s]}}]}`

	return []byte(fmt.Sprintf(listing, name, kind, elems))
}

func (f *fakePlane) list(name string) []byte {
	v4 := `{"prefix":{"addr":"203.0.113.0","len":24}}`
	var v6 string
	switch f.nft {
	case oldNft:
		v6 = `{"prefix":{"addr":"2001:db8:1::","len":48}}`
	case divergedNft:
		v6 = `{"prefix":{"addr":"2001:db8:3::","len":48}}`
	case newNft:
		v4 = `{"prefix":{"addr":"203.0.113.0","len":24}},{"prefix":{"addr":"192.0.2.0","len":24}}`
		v6 = `{"prefix":{"addr":"2001:db8:2::","len":48}}`
	case oldV4 + "flush set inet pbr ru_v6\n":
		v6 = ""
	default:
		f.t.Fatalf("unexpected nft batch: %q", f.nft)
	}
	if name == "ru_v4" {
		if f.fault == "wrong v4" && f.nftUpdates == 2 {
			v4 = ""
		}

		return nftListing(name, "ipv4_addr", v4)
	}
	if f.fault == "bad snapshot" || (f.fault == "bad v6" && f.nftUpdates == 2) {
		v6 = `"invalid"`
	}

	return nftListing(name, "ipv6_addr", v6)
}

func (f *fakePlane) applyBatch(ctx context.Context, text string) error {
	f.batches = append(f.batches, text)
	if f.fault == "reconfirm" {
		return errTestReloadPrimary
	}
	if f.nftUpdates == 1 && f.fault != "" {
		// One addition succeeded and an old route disappeared before the failure.
		f.routes[added] = true
		delete(f.routes, removed)
		switch f.fault {
		case "expired":
			<-ctx.Done()

			return ctx.Err()
		case "cancel batch":
			f.cancel()

			return nil
		case "post-check", "write":
			return nil
		default:
			return errTestReloadPrimary
		}
	}
	if f.fault == "runtime rollback" {
		return errTestReloadSecond
	}
	if f.fault == "silent batch" {
		return nil
	}
	for raw := range strings.SplitSeq(text, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "network "):
			f.routes[strings.Fields(line)[1]] = true
		case strings.HasPrefix(line, "no network "):
			delete(f.routes, strings.Fields(line)[2])
		}
	}

	return nil
}

func (f *fakePlane) run(ctx context.Context, input, binary string, args ...string) ([]byte, error) {
	f.checkLock()
	if err := ctx.Err(); err != nil {
		f.t.Fatalf("operation received expired context: %v", err)
	}
	if len(f.calls) == 0 && args[0] != "-C" {
		f.t.Fatal("first command must validate the candidate")
	}
	f.calls = append(f.calls, args[0])
	switch {
	case binary == DefaultNftBinary && args[0] == "-j":
		name := args[len(args)-1]
		f.calls[len(f.calls)-1] = name

		return f.list(name), nil
	case binary == DefaultNftBinary && args[0] == "-c":
		if !slices.Equal(args, []string{"-c", "-f", "-"}) || input == "" || f.checked != "" ||
			f.writes+f.nftUpdates+f.reloads+len(f.batches) != 0 {
			f.t.Fatalf("invalid nft precheck: %v %v", args, f.calls)
		}
		f.checked = input
		if f.fault == "nft check" {
			return nil, errTestNftCheck
		}

		return nil, nil
	case binary == DefaultNftBinary:
		f.nftUpdates++
		if !slices.Equal(args, []string{"-f", "-"}) {
			f.t.Fatalf("expected atomic nft batch: %v", args)
		}
		if f.nftUpdates == 1 && (f.checked == "" || input != f.checked) {
			f.t.Fatal("nft apply did not use the checked batch")
		}
		if f.nftUpdates == 2 {
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > RollbackTimeout {
				f.t.Fatal("missing independent rollback deadline")
			}
		}
		if f.nftUpdates == 2 && f.fault == "nft rollback" {
			return nil, errTestNftRollback
		}
		f.nft = input
		if f.nftUpdates == 1 && f.fault == "cancel" {
			f.cancel()
		}
		if f.nftUpdates == 1 && f.fault == "nft" {
			return nil, errTestReloadPrimary
		}

		return nil, nil
	case args[0] == "-C":
		raw, err := os.ReadFile(args[2])
		if err != nil || args[2] == f.path || args[1] != "-f" {
			f.t.Fatal("missing staged file", err)
		}
		f.candidate = string(raw)
		if f.fault == "syntax" {
			return nil, errTestSyntax
		}

		return nil, nil
	case args[0] == "-c":
		return []byte(f.running()), nil
	case args[0] == "-f":
		if f.nftUpdates == 0 {
			f.t.Fatal("BGP mutation before nft")
		}
		raw, err := os.ReadFile(args[1])
		if err != nil {
			return nil, err
		}

		return nil, f.applyBatch(ctx, string(raw))
	case args[0] == "--reload":
		f.reloads++
		if f.reloads == 1 {
			f.routes = map[string]bool{added: true, kept: true, newV6: true}
			if f.fault != "" {
				return nil, errTestReloadPrimary
			}
		} else {
			f.routes = map[string]bool{kept: true}
			if f.fault == "double reload" {
				return nil, errTestReloadSecond
			}
		}

		return nil, nil
	default:
		return nil, ErrInvalidConfig
	}
}

func (f *fakePlane) assertFinalReads() {
	f.t.Helper()
	want := []string{"-c", "ru_v4", "ru_v6"}
	if f.checked == "" {
		want = want[:1]
	}
	if len(f.calls) < len(want) || !slices.Equal(f.calls[len(f.calls)-len(want):], want) {
		f.t.Fatalf("missing post-check: %v", f.calls)
	}
	lock, err := fsio.AcquireLock(filepath.Join(filepath.Dir(f.path), SharedLockName))
	if err != nil {
		f.t.Fatal("lock not released", err)
	}
	fsio.CloseQuietly(lock)
}

func TestTransactionRollback(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		primary   error
		secondary error
		mode      string
		fault     string
	}{
		{errTestReloadPrimary, nil, ReloadModeIncremental, "partial"},
		{errTestReloadPrimary, nil, ReloadModeIncremental, "partial no force"},
		{context.DeadlineExceeded, nil, ReloadModeIncremental, "expired"},
		{context.Canceled, nil, ReloadModeReload, "cancel"},
		{context.Canceled, nil, ReloadModeIncremental, "cancel batch"},
		{errTestReloadPrimary, nil, ReloadModeReload, "reload"},
		{errTestReloadPrimary, nil, ReloadModeIncremental, "write"},
		{errTestReloadPrimary, nil, ReloadModeNone, "write"},
		{errTestReloadPrimary, nil, ReloadModeReload, "write"},
		{errTestReloadPrimary, nil, ReloadModeReload, "nft"},
		{errPostCheck, nil, ReloadModeIncremental, "post-check"},
		{errTestReloadPrimary, errTestReloadSecond, ReloadModeIncremental, "runtime rollback"},
		{errTestReloadPrimary, errTestNftRollback, ReloadModeIncremental, "nft rollback"},
		{errTestReloadPrimary, errTestNftRollback, ReloadModeReload, "nft rollback"},
		{errTestReloadPrimary, errPostCheck, ReloadModeReload, "wrong v4"},
		{errTestReloadPrimary, errTestReloadSecond, ReloadModeReload, "double reload"},
		{errTestReloadPrimary, errPostCheck, ReloadModeReload, "corrupt backup"},
		{errTestReloadPrimary, errPostCheck, ReloadModeIncremental, "silent batch"},
		{errTestReloadPrimary, ErrInvalidConfig, ReloadModeIncremental, "bad v6"},
	} {
		t.Run(tc.mode+"/"+tc.fault, func(t *testing.T) {
			t.Parallel()
			f, tx := newPlane(t, tc.mode, tc.fault)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f.cancel = cancel
			tx.cfg.Force = tc.fault != "partial no force"
			if tc.fault == "expired" {
				tx.cfg.ReloadTimeout = 250 * time.Millisecond
			}
			err := tx.apply(ctx, slog.New(slog.DiscardHandler), nil, targetNetworks())
			if !errors.Is(err, tc.primary) || errors.Is(err, ErrRolledBack) != (tc.secondary == nil) {
				t.Fatalf("unexpected transaction error: %v, calls %v", err, f.calls)
			}
			f.assertFinalReads()
			if tc.fault == "reload" && f.reloads != 2 {
				t.Fatalf("missing compensating reload: %v", f.calls)
			}
			if tx.cfg.UpdateNft && f.nftUpdates != 2 {
				t.Fatalf("missing nft compensation: %v", f.calls)
			}
			if tc.fault == "nft rollback" || tc.fault == "bad v6" || tc.fault == "wrong v4" {
				if f.reloads+len(f.batches) != 1 || f.routes[removed] {
					t.Fatalf("restored FRR without confirmed nft sets: %v", f.calls)
				}
			}
			if tc.secondary != nil {
				if !errors.Is(err, tc.secondary) || !errors.Is(err, ErrRollbackFailed) {
					t.Fatalf("missing rollback cause: %v", err)
				}

				return
			}
			raw, readErr := os.ReadFile(f.path)
			if readErr != nil || string(raw) != oldConfig || f.nft != oldNft ||
				len(f.routes) != 2 || !f.routes[kept] || !f.routes[removed] {
				t.Fatalf("inexact restoration: %v %q %s %v", readErr, raw, f.nft, f.routes)
			}
			if tc.fault == "partial" || tc.fault == "partial no force" {
				if len(f.batches) != 2 || strings.Contains(f.batches[0], "  network "+kept) != tx.cfg.Force ||
					!strings.Contains(f.batches[0], "  network "+added) ||
					strings.Contains(f.batches[1], kept) || strings.Contains(f.batches[1], newV6) ||
					!strings.Contains(f.batches[1], "no network "+added) || !strings.Contains(f.batches[1], "  network "+removed) {
					t.Fatalf("unexpected compensation: %q", f.batches)
				}
			}
		})
	}
}

func TestRollbackPrefixCoverage(t *testing.T) {
	t.Parallel()
	sets := networks{{netip.MustParsePrefix(added), netip.MustParsePrefix(kept)}, nil}
	subnet := networks{{netip.MustParsePrefix("203.0.113.128/25")}, nil}
	if err := sets.checkCoverage(subnet); err != nil {
		t.Fatal(err)
	}
	sets[ipv4] = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/26"), netip.MustParsePrefix("203.0.113.192/26")}
	if err := sets.checkCoverage(networks{{netip.MustParsePrefix(kept)}, nil}); !errors.Is(err, errNftCoverage) {
		t.Fatalf("accepted a gap inside the IPv4 prefix: %v", err)
	}
}

func TestRollbackRejectsUncoveredRoutes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		mode    string
		source  string
		reloads int
		batches int
	}{
		{ReloadModeIncremental, "runtime", 0, 1},
		{ReloadModeReload, "runtime", 1, 0},
		{ReloadModeReload, "file", 1, 0},
	} {
		t.Run(tc.mode+"/"+tc.source, func(t *testing.T) {
			t.Parallel()
			f, tx := newPlane(t, tc.mode, "partial")
			f.nft = divergedNft
			config := oldConfig
			if tc.source == "file" {
				delete(f.routes, removed)
				const end = "  ! END-RU-FEED-V6"
				config = strings.Replace(config, end, "  network "+removed+networkMap+"\n"+end, 1)
				if err := os.WriteFile(f.path, []byte(config), testFilePerm); err != nil {
					t.Fatal(err)
				}
			}

			err := tx.apply(t.Context(), slog.New(slog.DiscardHandler), nil, targetNetworks())
			if !errors.Is(err, errTestReloadPrimary) || !errors.Is(err, ErrRollbackFailed) ||
				!errors.Is(err, errNftCoverage) || errors.Is(err, ErrRolledBack) || !strings.Contains(err.Error(), removed) {
				t.Fatalf("missing rollback coverage failure: %v", err)
			}
			f.assertFinalReads()
			raw, readErr := os.ReadFile(f.path)
			if readErr != nil || string(raw) != config || f.nftUpdates != 2 || f.nft != divergedNft {
				t.Fatalf("snapshots not restored: %v %q %q %v", readErr, raw, f.nft, f.calls)
			}
			if f.reloads != tc.reloads || len(f.batches) != tc.batches || f.routes[removed] ||
				strings.Contains(strings.Join(f.batches, "\n"), "  network "+removed) {
				t.Fatalf("unexpected FRR commands: %v %q", f.calls, f.batches)
			}
		})
	}
}

func TestTransactionSuccess(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{ReloadModeReload, ReloadModeIncremental} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			f, tx := newPlane(t, mode, "")
			f.nft = divergedNft
			if err := tx.apply(t.Context(), slog.New(slog.DiscardHandler), nil, targetNetworks()); err != nil {
				t.Fatal(err)
			}
			f.assertFinalReads()
			raw, err := os.ReadFile(f.path)
			if err != nil || string(raw) != f.candidate || string(raw) == oldConfig || f.nft != newNft || f.nftUpdates != 1 {
				t.Fatalf("wrong commit: %v %s %s", err, raw, f.nft)
			}
			if !f.routes[added] || !f.routes[kept] || !f.routes[newV6] || f.routes[removed] {
				t.Fatal("unexpected runtime", f.routes)
			}
		})
	}
}

func TestTransactionConfigOnly(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{ReloadModeNone, ReloadModeReload, ReloadModeIncremental} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			f, tx := newPlane(t, mode, "")
			tx.cfg.ReloadOK = mode == ReloadModeNone
			tx.cfg.UpdateNft = true
			logger := slog.New(slog.DiscardHandler)
			err := tx.apply(t.Context(), logger, nil, targetNetworks())
			if !errors.Is(err, ErrInvalidConfig) || len(f.calls)+f.writes != 0 {
				t.Fatalf("accepted nft without live FRR: %v %v", err, f.calls)
			}

			tx.cfg.UpdateNft = false
			if err = tx.apply(t.Context(), logger, nil, targetNetworks()); err != nil {
				t.Fatal(err)
			}
			raw, readErr := os.ReadFile(f.path)
			if readErr != nil || string(raw) != f.candidate || string(raw) == oldConfig || f.writes != 1 ||
				!slices.Equal(f.calls, []string{"-C", "-c", "-c"}) || f.nft != oldNft || !f.routes[removed] {
				t.Fatalf("expected only frr.conf to change: %v %q %v", readErr, raw, f.calls)
			}
		})
	}
}

func TestBeforeApplyRejectsConflictAfterNftCheck(t *testing.T) {
	t.Parallel()
	f, tx := newPlane(t, ReloadModeIncremental, "")
	tx.cfg.BeforeApply = func() error {
		f.checkLock()
		if f.checked != newNft {
			t.Fatalf("guard ran before nft validation: %v", f.calls)
		}

		return fsio.ErrArtifact
	}
	err := tx.apply(t.Context(), slog.New(slog.DiscardHandler), nil, targetNetworks())
	if !errors.Is(err, fsio.ErrArtifact) || f.nftUpdates+f.writes+f.reloads+len(f.batches) != 0 {
		t.Fatalf("expected conflict without mutations: %v, calls=%v", err, f.calls)
	}
}

func TestTransactionLockCancellation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, tx := newPlane(t, ReloadModeReload, "")
		lock, err := fsio.AcquireLock(filepath.Join(filepath.Dir(f.path), SharedLockName))
		if err != nil {
			t.Fatal(err)
		}
		defer fsio.CloseQuietly(lock)

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() {
			synctest.Wait()
			cancel()
		}()
		err = tx.apply(ctx, slog.New(slog.DiscardHandler), nil, targetNetworks())
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "wait lock") || len(f.calls)+f.writes != 0 {
			t.Fatalf("lock wait: %v %v", err, f.calls)
		}
	})
}

func TestRunStagedCleanup(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		commandErr error
		name       string
		missing    bool
	}{
		{nil, "remove failure", false},
		{errTestSyntax, "command and remove failure", false},
		{nil, "already removed", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, tx := newPlane(t, ReloadModeReload, "")
			tx.run = func(_ context.Context, _, _ string, args ...string) ([]byte, error) {
				path := args[len(args)-1]
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if !tc.missing {
					// A nonempty directory fails removal even when the tests run as root.
					if err := os.MkdirAll(filepath.Join(path, "child"), 0o700); err != nil {
						t.Fatal(err)
					}
				}

				return nil, tc.commandErr
			}
			err := tx.runStaged(t.Context(), oldConfig, "-C", "-f")
			if tc.missing {
				if err != nil {
					t.Fatal(err)
				}

				return
			}
			if !errors.Is(err, unix.ENOTEMPTY) || (tc.commandErr != nil && !errors.Is(err, tc.commandErr)) {
				t.Fatalf("lost staging error: %v", err)
			}
		})
	}
}

func TestTransactionPrecheck(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{ReloadModeReload, ReloadModeIncremental, ReloadModeNone} {
		for _, tc := range []struct {
			want   error
			name   string
			config string
			fault  string
		}{
			{errTestSyntax, "syntax", oldConfig, "syntax"},
			{errTestSyntax, "unchanged", oldConfig, "syntax"},
			{errTestNftCheck, "nft check", oldConfig, "nft check"},
			{ErrFeedBlock, "duplicate", oldConfig + "  ! END-RU-FEED-V4\n", ""},
			{ErrFeedBlock, "context", strings.Replace(oldConfig, "ipv6 unicast", "ipv4 unicast", 1), ""},
			{ErrFeedBlock, "exit", strings.Replace(oldConfig, "  ! BEGIN", " exit\n  ! BEGIN", 1), ""},
			{ErrFeedBlock, "unmasked", strings.Replace(oldConfig, kept, "203.0.113.1/24", 1), ""},
			{ErrInvalidConfig, "snapshot", oldConfig, "bad snapshot"},
		} {
			if mode == ReloadModeNone && (tc.name == "unchanged" || tc.name == "nft check" || tc.name == "snapshot") {
				continue
			}
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				f, tx := newPlane(t, mode, tc.fault)
				if err := os.WriteFile(f.path, []byte(tc.config), testFilePerm); err != nil {
					t.Fatal(err)
				}
				target := targetNetworks()
				if tc.name == "unchanged" {
					target = networks{{netip.MustParsePrefix(kept)}, nil}
				}
				err := tx.apply(t.Context(), slog.New(slog.DiscardHandler), nil, target)
				if tc.fault == "nft check" && (f.checked != newNft || f.nft != oldNft || errors.Is(err, ErrRolledBack)) {
					t.Fatalf("nft precheck changed state: %v %v", err, f.calls)
				}
				raw, readErr := os.ReadFile(f.path)
				if !errors.Is(err, tc.want) || readErr != nil || string(raw) != tc.config ||
					f.nftUpdates+f.writes+f.reloads+len(f.batches) != 0 {
					t.Fatalf("precheck: %v file: %v calls: %v", err, readErr, f.calls)
				}
			})
		}
	}
}

func TestTransactionRejectsManagedNetworkOutsideMarkers(t *testing.T) {
	t.Parallel()
	const (
		beginV4 = "  ! BEGIN-RU-FEED-V4"
		endV6   = "  ! END-RU-FEED-V6"
		strayV6 = "  network 2001:db8:1::/48 route-map MARK-RU-EXIT"
	)
	vrf := strings.Replace(oldConfig, "router bgp 64496", "router bgp 64496 vrf transit", 1)
	view := strings.Replace(oldConfig, "router bgp 64496", "router bgp 64496 view transit as-notation dot", 1)
	for _, tc := range []struct {
		name   string
		config string
	}{
		{"after IPv6 block", strings.Replace(oldConfig, endV6, endV6+"\n"+strayV6, 1)},
		{"before IPv4 block", strings.Replace(oldConfig, beginV4, "  network 198.51.100.0/24"+networkMap+"\n"+beginV4, 1)},
		{"reopened view", view + "router bgp 64496 view transit\n address-family ipv6 unicast\n" +
			strayV6 + "\n exit-address-family\nexit\n"},
		{"implicit IPv4 unicast", oldConfig + `router bgp 64496 as-notation plain
 network 198.51.100.0/24 route-map MARK-RU-EXIT
exit`},
		{"shorthand IPv4", oldConfig + "router bgp 64496\n address-family ipv4\n" +
			"  network 198.51.100.0/24" + networkMap + "\n exit-address-family\nexit\n"},
		{"shorthand IPv6", oldConfig + "router bgp 64496\n address-family ipv6\n" +
			strayV6 + "\n exit-address-family\nexit\n"},
		{"equivalent ASDOT VRF", strings.Replace(vrf, "vrf transit", "vrf transit as-notation dot+", 1) +
			"router bgp 0.64496 vrf transit as-notation dot+\n address-family ipv6 unicast\n" +
			strayV6 + "\n exit-address-family\nexit\n"},
		{"reopened with plain notation", oldConfig + `router bgp 64496 as-notation plain
 address-family ipv6 unicast
  network 2001:db8:1::/48 route-map MARK-RU-EXIT
 exit-address-family
exit
`},
		{"reopened VRF", vrf + `router bgp  64496 vrf transit
 address-family ipv4  unicast
  network 198.51.100.0/24 backdoor route-map MARK-RU-EXIT
 exit-address-family
exit
`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, tx := newPlane(t, ReloadModeReload, "reload")
			delete(f.routes, removed)
			f.nft = divergedNft
			if err := os.WriteFile(f.path, []byte(tc.config), testFilePerm); err != nil {
				t.Fatal(err)
			}

			err := tx.apply(t.Context(), slog.New(slog.DiscardHandler), nil, targetNetworks())
			if !errors.Is(err, ErrFeedBlock) || !strings.Contains(err.Error(), "outside") ||
				!strings.Contains(err.Error(), tx.cfg.RouteMap) {
				t.Errorf("expected managed network outside markers: %v", err)
			}
			raw, readErr := os.ReadFile(f.path)
			if readErr != nil || string(raw) != tc.config || f.writes != 0 || len(f.calls) != 0 {
				t.Fatalf("unexpected transaction activity: %v writes=%d calls=%v", readErr, f.writes, f.calls)
			}
		})
	}
}

func TestTransactionRejectsInvalidBGPHeader(t *testing.T) {
	t.Parallel()
	for _, header := range []string{
		"64496 vrf", "64496 view invalid!", "64496 vrf one vrf two", "64496 view one view two", "64496 vrf one view two",
		"64496 as-notation", "64496 as-notation unknown", "64496 as-notation dot as-notation plain", "64496 unknown option",
		"0.0", "65536.1", "1.65536", "1.2.3", ".64496", "1.", "+0.64496", "0.-64496", "AS0.64496",
		"0", "4294967296", "+64496", "0.64496 unknown option",
	} {
		t.Run(header, func(t *testing.T) {
			t.Parallel()
			f, tx := newPlane(t, ReloadModeReload, "")
			config := oldConfig + "router bgp " + header + "\nexit\n"
			if err := os.WriteFile(f.path, []byte(config), testFilePerm); err != nil {
				t.Fatal(err)
			}
			err := tx.apply(t.Context(), slog.New(slog.DiscardHandler), nil, targetNetworks())
			raw, readErr := os.ReadFile(f.path)
			if !errors.Is(err, ErrFeedBlock) || readErr != nil || string(raw) != config || f.writes != 0 || len(f.calls) != 0 {
				t.Fatalf("invalid header: %v file: %v writes=%d calls=%v", err, readErr, f.writes, f.calls)
			}
		})
	}
}

func TestMarkerNetworksAllowsUnrelatedRoutes(t *testing.T) {
	t.Parallel()
	const (
		other = "  network 198.51.100.0/24 route-map MARK-RU-EXIT-OTHER\n"
		extra = `router bgp 64497
 address-family ipv4 unicast
  network 198.51.100.0/24 route-map MARK-RU-EXIT
 exit-address-family
exit
router bgp 64496 vrf transit
 address-family ipv6 unicast
  network 2001:db8:1::/48 route-map MARK-RU-EXIT
 exit-address-family
exit
router bgp 64496 view transit as-notation dot+
 address-family ipv6 unicast
  network 2001:db8:1::/48 route-map MARK-RU-EXIT
 exit-address-family
exit
router bgp 64496
 address-family ipv4 multicast
  network 198.51.100.0/24 route-map MARK-RU-EXIT
 exit-address-family
exit
`
	)
	config := strings.Replace(oldConfig, "  neighbor", other+"  neighbor", 1)
	_, got, err := markerNetworks(config+extra, testRUConfig("frr.conf"))
	if err != nil || !got.equal(networks{{netip.MustParsePrefix(kept)}, nil}) {
		t.Fatalf("unrelated routes affected managed networks: %v %v", got, err)
	}
}

func TestUnsafeConfig(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"symlink", "fifo", "directory", "oversize"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			f, tx := newPlane(t, ReloadModeReload, "")
			path := f.path + ".unsafe"
			var err error
			want := fsio.ErrArtifact
			switch kind {
			case "symlink":
				err = os.Symlink(f.path, path)
				want = unix.ELOOP
			case "fifo":
				err = unix.Mkfifo(path, 0o600)
			case "directory":
				err = os.Mkdir(path, 0o700)
			case "oversize":
				path = f.path
				err = os.Truncate(path, maxConfigBytes+1)
			}
			if err != nil {
				t.Fatal(err)
			}
			tx.cfg.ConfPath = path
			err = tx.apply(t.Context(), slog.New(slog.DiscardHandler), nil, targetNetworks())
			if !errors.Is(err, want) || len(f.calls)+f.writes != 0 {
				t.Fatalf("unsafe file: %v calls: %v", err, f.calls)
			}
		})
	}
}

func TestUnchangedTransaction(t *testing.T) {
	t.Parallel()
	for _, fault := range []string{"nft only", "reconfirm"} {
		t.Run(fault, func(t *testing.T) {
			t.Parallel()
			f, tx := newPlane(t, ReloadModeIncremental, fault)
			delete(f.routes, removed)
			tx.cfg.Force = fault == "reconfirm"
			target := networks{{netip.MustParsePrefix(kept)}, nil}
			err := tx.apply(t.Context(), slog.New(slog.DiscardHandler), nil, target)
			f.assertFinalReads()
			if tx.cfg.Force {
				if !errors.Is(err, ErrRolledBack) || !errors.Is(err, errTestReloadPrimary) ||
					len(f.batches) != 1 || !strings.Contains(f.batches[0], "  network "+kept) || f.nft != oldNft {
					t.Fatalf("reconfirmation inverted: %v %v %s", err, f.batches, f.nft)
				}
			} else if err != nil || f.nftUpdates != 1 || len(f.batches) != 0 {
				t.Fatalf("unchanged: %v %v", err, f.calls)
			}
			if !f.routes[kept] || f.writes != 0 || f.candidate != oldConfig {
				t.Fatal("changed pre-existing state")
			}
		})
	}
}

func TestNftSnapshot(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		elem string
		want string
	}{
		{"host", `"192.0.2.1"`, "192.0.2.1/32"},
		{"range", `{"range":["192.0.2.0","192.0.2.127"]}`, "192.0.2.0/25"},
		{"merged", `{"range":["192.0.2.0","192.0.2.127"]},{"prefix":{"addr":"192.0.2.128","len":25}}`, added},
		{"backwards", `{"range":["192.0.2.1","192.0.2.0"]}`, ""},
		{"wrong family", `"2001:db8::1"`, ""},
		{"truncated", `{"range":["192.0.2.0"]}`, ""},
		{"unsupported", `{"elem":{"val":"192.0.2.1","timeout":20}}`, ""},
		{"zero length", `{"prefix":{"addr":"192.0.2.0","len":0}}`, ""},
		{"unmasked", `{"prefix":{"addr":"192.0.2.1","len":24}}`, ""},
		{"bad length", `{"prefix":{"addr":"192.0.2.0","len":33}}`, ""},
		{"junk", `"192.0.2.1",null`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ps, err := parseNftSet(nftListing("ru_v4", "ipv4_addr", tc.elem), "ru_v4", true)
			if tc.want == "" {
				if err == nil || ps != nil {
					t.Fatalf("accepted invalid snapshot: %v %v", ps, err)
				}
			} else if err != nil || len(ps) != 1 || ps[0].String() != tc.want {
				t.Fatalf("snapshot: %v %v", ps, err)
			}
		})
	}
	for _, data := range [][]byte{
		nil, []byte(`{"nftables":[]}`), nftListing("ru_v6", "ipv6_addr", ""),
		append(nftListing("ru_v4", "ipv4_addr", ""), 'x'),
	} {
		if ps, err := parseNftSet(data, "ru_v4", true); err == nil || ps != nil {
			t.Fatalf("accepted bad listing: %s", data)
		}
	}
}

func TestRuntimeImplicitIPv4(t *testing.T) {
	t.Parallel()
	const router = "router bgp 65536"
	r := routers{router, router}
	live := "router bgp 1.0 as-notation dot\n network " + kept + networkMap + "\nexit\nend\n"
	got, err := r.parseRuntime(live, "MARK-RU-EXIT", targetNetworks())
	if err != nil || !got.equal(networks{{netip.MustParsePrefix(kept)}, nil}) {
		t.Fatalf("implicit IPv4 unicast: %v %v", got, err)
	}
}

func TestRuntimeUnicastShorthand(t *testing.T) {
	t.Parallel()
	const router = "router bgp 64496"
	r := routers{router, router}
	want := networks{{netip.MustParsePrefix(kept)}, {netip.MustParsePrefix(newV6)}}
	for _, headers := range [][familyCount]string{
		families(),
		{"address-family ipv4", "address-family ipv6"},
		{"ADDRESS-FAMILY  IPv4", "Address-Family\tIPV6"},
	} {
		live := router + "\n " + headers[ipv4] + "\n  network " + kept + networkMap +
			"\n exit-address-family\n " + headers[ipv6] + "\n  network " + newV6 + networkMap +
			"\n exit-address-family\nexit\nend\n"
		got, err := r.parseRuntime(live, "MARK-RU-EXIT", targetNetworks())
		if err != nil || !got.equal(want) {
			t.Fatalf("unicast headers %v: %v %v", headers, got, err)
		}
	}
}

func TestRuntimeScope(t *testing.T) {
	t.Parallel()
	const router = "router bgp 64496 vrf transit"
	r := routers{router, router}
	live := strings.Replace(oldConfig, "router bgp 64496", "router bgp 0.64496 vrf transit as-notation dot+", 1)
	target := targetNetworks()
	other := strings.Replace(oldConfig, kept, added, 1)
	view := strings.Replace(other, "router bgp 64496", "router bgp 64496 view transit as-notation dot", 1)
	got, err := r.parseRuntime(other+view+live+"end\n", "MARK-RU-EXIT", target)
	if err != nil || !got.equal(networks{{netip.MustParsePrefix(kept)}, nil}) {
		t.Fatalf("wrong VRF: %v %v", got, err)
	}
	for _, bad := range []string{
		"", live, other + "end\n",
		live + "router bgp 64496 as-notation bad\nend\n",
		strings.Replace(live, networkMap, " route-map OTHER", 1) + "end\n",
		strings.Replace(live, kept, "invalid", 1) + "end\n",
		strings.Replace(live, kept+networkMap, "", 1) + "end\n",
	} {
		if ps, err := r.parseRuntime(bad, "MARK-RU-EXIT", target); err == nil || len(ps[ipv4])+len(ps[ipv6]) > 0 {
			t.Fatalf("accepted bad runtime: %q", bad)
		}
	}
}

func TestTransactionBounds(t *testing.T) {
	t.Parallel()
	var out boundedOutput
	if n, err := out.Write(make([]byte, maxConfigBytes)); n != maxConfigBytes || err != nil {
		t.Fatalf("exact limit: %d %v", n, err)
	}
	if n, err := out.Write([]byte{0}); n != 0 || !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("oversize output: %d %v", n, err)
	}
	f, tx := newPlane(t, ReloadModeNone, "")
	err := tx.StageAndCheckConfig(t.Context(), strings.Repeat("x", maxConfigBytes+1))
	if !errors.Is(err, ErrInvalidConfig) || len(f.calls) != 0 {
		t.Fatalf("oversize candidate: %v", err)
	}
	for _, bad := range []networks{
		{},
		{{netip.MustParsePrefix("192.0.2.1/24")}, nil},
		{nil, {netip.MustParsePrefix(added)}},
	} {
		err = tx.apply(t.Context(), slog.New(slog.DiscardHandler), nil, bad)
		if !errors.Is(err, ErrFeedBlock) || len(f.calls) != 0 {
			t.Fatalf("invalid target: %v", err)
		}
	}
}

func TestUnchangedRuntimeDrift(t *testing.T) {
	t.Parallel()
	f, tx := newPlane(t, ReloadModeIncremental, "")
	target := networks{{netip.MustParsePrefix(kept)}, nil}
	err := tx.apply(t.Context(), slog.New(slog.DiscardHandler), nil, target)
	if !errors.Is(err, ErrFeedBlock) || f.nftUpdates+f.writes+len(f.batches) != 0 {
		t.Fatalf("unexpected publication on drift: %v %v", err, f.calls)
	}
}

func TestCommandCancellation(t *testing.T) {
	t.Parallel()
	binary, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatal(err)
	}
	tx := transaction{cfg: Config{ReloadTimeout: 250 * time.Millisecond}, run: runCommand}
	out, err := tx.frrCommand(t.Context(), binary, "60")
	var exitErr *exec.ExitError
	if !errors.Is(err, context.DeadlineExceeded) || !errors.As(err, &exitErr) || exitErr.Exited() || out != nil {
		t.Fatalf("expected command termination on timeout, got %v", err)
	}
}

func TestAllPartialNetworkSets(t *testing.T) {
	t.Parallel()
	const router = "router bgp 64496"
	r := routers{router, router}
	universe := [...]string{kept, added, removed, newV6}
	state := func(mask int) networks {
		var n networks
		for i, raw := range universe {
			if mask&(1<<i) != 0 {
				p := netip.MustParsePrefix(raw)
				family := ipv6
				if p.Addr().Is4() {
					family = ipv4
				}
				n[family] = append(n[family], p)
			}
		}

		return n
	}
	for previous := range 1 << len(universe) {
		for current := range 1 << len(universe) {
			f := fakePlane{routes: make(map[string]bool)}
			for i, p := range universe {
				if current&(1<<i) != 0 {
					f.routes[p] = true
				}
			}
			batch := r.batch("MARK-RU-EXIT", state(current), state(previous), false)
			if err := f.applyBatch(t.Context(), batch); err != nil {
				t.Fatal(err)
			}
			for i, p := range universe {
				want := previous&(1<<i) != 0
				if f.routes[p] != want || (want && strings.Contains(batch, "no network "+p)) {
					t.Fatalf("previous=%b current=%b prefix=%s batch=%q", previous, current, p, batch)
				}
			}
		}
	}
}

//go:build windows

package grctl

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/sys/windows"
	"golang.org/x/term"
)

func TestTerminalPasswordCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if pass, err := terminalPassword(ctx, os.Stdin); pass != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled prompt: %v", err)
	}
}

func TestPasswordWaitError(t *testing.T) {
	pass, err := readPassword(t.Context(), 0)
	if pass != nil || !errors.Is(err, windows.ERROR_INVALID_HANDLE) {
		t.Fatalf("invalid console handle: %v", err)
	}
}

func TestPasswordWaitDeadline(t *testing.T) {
	event, err := windows.CreateEvent(nil, 0, 0, nil)
	check(t, err)
	defer func() { check(t, windows.CloseHandle(event)) }()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if pass, readErr := readPassword(ctx, event); pass != nil || !errors.Is(readErr, context.DeadlineExceeded) {
		t.Fatalf("waiting for input: %v", readErr)
	}
}

func TestReadConsoleByteNonCharacterEvent(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	checkConsoleInterrupt(ctx, t, nil, context.DeadlineExceeded)
}

func TestReadConsoleByteEarlyCancelNotFound(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	checkConsoleInterrupt(ctx, t, cancel, context.Canceled)
}

func checkConsoleInterrupt(ctx context.Context, t *testing.T, cancelCtx context.CancelFunc, want error) {
	t.Helper()
	var inRead atomic.Bool
	earlyCancelSeen := make(chan struct{})
	earlyCancels := 0
	aborted := make(chan struct{})
	abortRead := sync.OnceFunc(func() { close(aborted) })
	interrupted := false
	wait := func() (uint32, error) { return windows.WAIT_OBJECT_0, nil }
	read := func() error {
		if cancelCtx != nil {
			cancelCtx()
			select {
			case <-earlyCancelSeen:
			case <-time.After(2 * time.Second):
				t.Error("missing early cancellation")
				return windows.ERROR_TIMEOUT
			}
		}
		inRead.Store(true)
		defer inRead.Store(false)
		select {
		case <-aborted:
			interrupted = true
			return windows.ERROR_OPERATION_ABORTED
		case <-time.After(2 * time.Second):
			t.Error("console read was not canceled")
			return windows.ERROR_TIMEOUT
		}
	}
	abort := func() error {
		if !inRead.Load() {
			earlyCancels++
			if earlyCancels == 1 {
				close(earlyCancelSeen)
			}
			return windows.ERROR_NOT_FOUND
		}
		abortRead()
		return nil
	}
	if err := readConsoleByte(ctx, wait, read, abort); !errors.Is(err, want) {
		t.Fatalf("blocked console read: %v", err)
	}
	if cancelCtx != nil && earlyCancels < 1 {
		t.Fatal("expected cancellation before the read")
	}
	if !interrupted {
		t.Fatal("cancellation did not interrupt the read")
	}
}

func TestPasswordModeRestoredOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	const original = uint32(windows.ENABLE_ECHO_INPUT | windows.ENABLE_LINE_INPUT | windows.ENABLE_INSERT_MODE)
	mode := original
	setMode := func(value uint32) error {
		mode = value
		return nil
	}
	pass, err := withPasswordMode(ctx, mode, setMode, func() ([]byte, error) {
		if mode != windows.ENABLE_INSERT_MODE {
			t.Errorf("password mode: %x", mode)
		}
		cancel()
		return []byte("input"), nil
	})
	if pass != nil || !errors.Is(err, context.Canceled) || mode != original {
		t.Fatalf("canceled prompt: err=%v mode=%x", err, mode)
	}
}

func TestTerminalPasswordDeadline(t *testing.T) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		t.Skip("requires a Windows console")
	}
	defer goleak.VerifyNone(t)
	mode := func() uint32 {
		t.Helper()
		var value uint32
		if err := windows.GetConsoleMode(windows.Handle(os.Stdin.Fd()), &value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	before := mode()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if pass, err := terminalPassword(ctx, os.Stdin); pass != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timed out prompt: %v", err)
	}
	if mode() != before {
		t.Fatal("console mode changed")
	}
}

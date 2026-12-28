package grctl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows"

	"github.com/ioplane/georoute/internal/controlplane/client"
)

func terminalPassword(ctx context.Context, f *os.File) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("prompt: %w", err)
	}
	handle := windows.Handle(f.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		return nil, fmt.Errorf("console mode: %w", err)
	}
	setMode := func(value uint32) error { return windows.SetConsoleMode(handle, value) }
	return withPasswordMode(ctx, mode, setMode, func() ([]byte, error) {
		if err := windows.FlushConsoleInputBuffer(handle); err != nil {
			return nil, fmt.Errorf("flush console input: %w", err)
		}
		return readPassword(ctx, handle)
	})
}

//nolint:nonamedreturns // Discard the password if restoring the console fails.
func withPasswordMode(ctx context.Context, mode uint32, setMode func(uint32) error,
	read func() ([]byte, error),
) (pass []byte, err error) {
	const disable = windows.ENABLE_ECHO_INPUT | windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT |
		windows.ENABLE_MOUSE_INPUT | windows.ENABLE_WINDOW_INPUT
	if err = setMode(mode &^ disable); err != nil {
		return nil, fmt.Errorf("disable console echo: %w", err)
	}
	defer func() {
		restoreErr := setMode(mode)
		if err == nil && ctx.Err() != nil {
			err = fmt.Errorf("prompt: %w", ctx.Err())
		}
		if restoreErr != nil {
			err = errors.Join(err, fmt.Errorf("restore console mode: %w", restoreErr))
		}
		if err != nil {
			clear(pass)
			pass = nil
		}
	}()
	return read()
}

// CancelIoEx can run before ReadFile has entered the kernel.
func cancelConsoleRead(readDone <-chan struct{}, cancel func() error) error {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := cancel(); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
			return err
		}
		select {
		case <-readDone:
			return nil
		case <-ticker.C:
		}
	}
}

func readConsoleByte(ctx context.Context, wait func() (uint32, error), read, cancel func() error) error {
	for ctx.Err() == nil {
		event, err := wait()
		if err != nil {
			return fmt.Errorf("wait for console: %w", err)
		}
		if event == uint32(windows.WAIT_TIMEOUT) {
			continue
		}
		if event != windows.WAIT_OBJECT_0 {
			return client.ErrAuth
		}
		// A non-character event can signal the handle without satisfying ReadFile.
		readDone := make(chan struct{})
		cancelDone := make(chan error, 1)
		if ctx.Err() != nil {
			break
		}
		stop := context.AfterFunc(ctx, func() { cancelDone <- cancelConsoleRead(readDone, cancel) })
		err = read()
		close(readDone)
		if !stop() {
			if cancelErr := <-cancelDone; cancelErr != nil {
				return fmt.Errorf("prompt: %w", errors.Join(ctx.Err(), cancelErr))
			}
		}
		if ctx.Err() != nil {
			break
		}
		if err != nil {
			return client.ErrAuth
		}
		return nil
	}
	return fmt.Errorf("prompt: %w", ctx.Err())
}

func readPassword(ctx context.Context, handle windows.Handle) ([]byte, error) {
	const pollMillis = 50
	const maxPassword = 4096
	pass := make([]byte, 0, maxPassword)
	var b [1]byte
	defer clear(b[:])
	var n uint32
	wait := func() (uint32, error) { return windows.WaitForSingleObject(handle, pollMillis) }
	read := func() error { return windows.ReadFile(handle, b[:], &n, nil) }
	cancel := func() error { return windows.CancelIoEx(handle, nil) }
	for {
		if err := readConsoleByte(ctx, wait, read, cancel); err != nil {
			clear(pass)
			return nil, err
		}
		if n != 1 {
			clear(pass)
			return nil, client.ErrAuth
		}
		switch b[0] {
		case '\r', '\n':
			return pass, nil
		case '\x03':
			clear(pass)
			return nil, context.Canceled
		case '\b', '\x7f':
			if len(pass) > 0 {
				pass[len(pass)-1] = 0
				pass = pass[:len(pass)-1]
			}
		default:
			if len(pass) == maxPassword {
				clear(pass)
				return nil, client.ErrAuth
			}
			pass = append(pass, b[0])
		}
	}
}

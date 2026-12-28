//go:build unix

package grctl

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"

	"golang.org/x/sys/unix"
	"golang.org/x/term"

	"github.com/ioplane/georoute/internal/controlplane/client"
)

func terminalPassword(ctx context.Context, f *os.File) ([]byte, error) {
	fd := int(f.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return nil, client.ErrAuth
	}
	pass, err := readPassword(ctx, fd)
	return pass, errors.Join(err, term.Restore(fd, state))
}

func readPassword(ctx context.Context, fd int) ([]byte, error) {
	const pollMillis = 50
	const maxPassword = 4096
	if fd < 0 || fd > math.MaxInt32 {
		return nil, client.ErrAuth
	}
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	pass := make([]byte, 0, maxPassword)
	var b [1]byte
	defer clear(b[:])
	for ctx.Err() == nil {
		n, err := unix.Poll(poll, pollMillis)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return pass, client.ErrAuth
		}
		if n == 0 {
			continue
		}
		n, err = unix.Read(fd, b[:])
		if err != nil || n != 1 {
			return pass, client.ErrAuth
		}
		switch b[0] {
		case '\r', '\n':
			return pass, nil
		case '\x03':
			return pass, context.Canceled
		case '\x04':
			return pass, client.ErrAuth
		case '\b', '\x7f':
			pass = backspace(pass)
		default:
			if len(pass) == maxPassword {
				return pass, client.ErrAuth
			}
			pass = append(pass, b[0])
		}
	}
	return pass, fmt.Errorf("prompt: %w", ctx.Err())
}

func backspace(pass []byte) []byte {
	if len(pass) == 0 {
		return pass
	}
	pass[len(pass)-1] = 0
	return pass[:len(pass)-1]
}

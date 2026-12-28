//go:build unix

package grctl

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"go.uber.org/goleak"
)

func TestReadPassword(t *testing.T) {
	defer goleak.VerifyNone(t)
	r, w, err := os.Pipe()
	check(t, err)
	defer r.Close()
	defer w.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond*20)
	defer cancel()
	if _, err = readPassword(ctx, int(r.Fd())); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	_, err = w.WriteString("ab\bcd\n\x03")
	check(t, err)
	pass, err := readPassword(t.Context(), int(r.Fd()))
	check(t, err)
	if string(pass) != "acd" {
		t.Fatal("password mismatch")
	}
	if _, err = readPassword(t.Context(), int(r.Fd())); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

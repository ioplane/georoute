// Command grctl controls a GeoRoute daemon.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/ioplane/georoute/internal/grctl"
)

var (
	version = "dev"
	commit  = "unknown" //nolint:gochecknoglobals // Set by the linker.
)

func main() { os.Exit(run(os.Args[1:])) }
func run(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return grctl.Run(ctx, args, version, commit, os.Stdin, os.Stdout, os.Stderr)
}

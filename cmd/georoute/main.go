// Command georoute fetches country prefix feeds from RIPE Stat, an edge IP
// intelligence snapshot, or multiple autonomous routing/geolocation providers,
// computes an exact minimal CIDR cover, and updates FRRouting + nftables,
// GoBGP JSON feeds, Cisco IOS XE routers, or plain CIDR files.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/ioplane/georoute/internal/app"
)

// version is overwritten at link time via `-X main.version=…` in GoReleaser,
// Containerfile, or Makefile. The literal "dev" is the unstamped fallback.
var version = "dev"

func main() {
	os.Exit(realMain(os.Args[1:]))
}

func realMain(args []string) int {
	sigCtx, sigStop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer sigStop()

	return app.RunCLI(sigCtx, args, version)
}

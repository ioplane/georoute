package frr

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"strings"

	"github.com/ioplane/georoute/internal/cover"
)

// ApplyNft atomically flushes and repopulates inet pbr {<cc>_v4, <cc>_v6} via `nft -f -`.
func ApplyNft(ctx context.Context, cfg Config, v4, v6 []netip.Prefix) error {
	var script strings.Builder
	_, _ = fmt.Fprintf(&script, "flush set %s %s\n", nftTable, cfg.NftSetV4)
	if len(v4) > 0 {
		_, _ = fmt.Fprintf(&script, "add element %s %s { %s }\n", nftTable, cfg.NftSetV4, cover.JoinCSV(v4))
	}
	_, _ = fmt.Fprintf(&script, "flush set %s %s\n", nftTable, cfg.NftSetV6)
	if len(v6) > 0 {
		_, _ = fmt.Fprintf(&script, "add element %s %s { %s }\n", nftTable, cfg.NftSetV6, cover.JoinCSV(v6))
	}

	timeout := cfg.NftTimeout
	if timeout <= 0 {
		timeout = DefaultNftTimeout
	}
	nftBin := cfg.NftBinary
	if nftBin == "" {
		nftBin = DefaultNftBinary
	}

	nftCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(nftCtx, nftBin, "-f", "-")
	cmd.Stdin = strings.NewReader(script.String())
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = []string{envPATH}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft -f: %w", err)
	}
	slog.Debug("applyNft completed",
		slog.String("v4_set", cfg.NftSetV4), slog.Int("v4_len", len(v4)),
		slog.String("v6_set", cfg.NftSetV6), slog.Int("v6_len", len(v6)))

	return nil
}

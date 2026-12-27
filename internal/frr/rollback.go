package frr

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/fsio"
)

// RollbackTimeout bounds the entire FRR and nftables restore and verification.
const RollbackTimeout = 10 * time.Second

var (
	// ErrRolledBack indicates that all pre-transaction snapshots passed verification.
	ErrRolledBack = errors.New("apply failed and rollback verified")
	// ErrRollbackFailed reports a failed restore or an unverifiable final state.
	ErrRollbackFailed = errors.New("rollback failed")
	errPostCheck      = errors.New("transaction post-check failed")
	errNftCoverage    = errors.New("restored nftables sets do not cover BGP prefix")
)

func (tx *transaction) commitPhase(ctx context.Context, before, after snapshot, changed bool) error {
	cfg := &tx.cfg
	var reloadAttempted bool
	err := ctx.Err()
	if err == nil && changed && cfg.ReloadOK && cfg.ReloadMode == ReloadModeIncremental {
		err = tx.syncRuntime(ctx, before.runtime, after.runtime, cfg.Force)
	}
	if err == nil && changed {
		err = tx.writeConfig(ctx, after.config)
	}
	if err == nil && changed && cfg.ReloadOK && cfg.ReloadMode == ReloadModeReload {
		reloadAttempted = true
		err = tx.reload(ctx)
	}
	if err == nil {
		err = tx.verify(ctx, after)
	}
	if err != nil {
		return tx.rollback(ctx, before, err, reloadAttempted)
	}

	return nil
}

func (tx *transaction) writeConfig(ctx context.Context, text string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("before writing frr.conf: %w", err)
	}
	if err := tx.write(tx.cfg.ConfPath, []byte(text)); err != nil {
		return fmt.Errorf("write frr.conf: %w", err)
	}

	return nil
}

func (tx *transaction) rollback(ctx context.Context, before snapshot, cause error, reloadAttempted bool) error {
	restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), RollbackTimeout)
	defer cancel()

	restore := *tx
	restore.cfg.ReloadTimeout = RollbackTimeout
	restore.cfg.NftTimeout = RollbackTimeout
	err := restore.restoreState(restoreCtx, before, reloadAttempted)
	if err != nil {
		return errors.Join(cause, ErrRollbackFailed, err)
	}

	return errors.Join(cause, ErrRolledBack)
}

func (tx *transaction) restoreState(ctx context.Context, before snapshot, reloadAttempted bool) error {
	var nftErr, reloadErr, runtimeErr error
	syncNeeded := reloadAttempted || (tx.cfg.ReloadOK && tx.cfg.ReloadMode == ReloadModeIncremental)
	if tx.cfg.UpdateNft {
		nftErr = tx.applyNft(ctx, tx.renderNft(before.nft))
		nftErr = errors.Join(nftErr, tx.verifyNft(ctx, before.nft))
		// A full reload can announce file prefixes before reconciliation restores the runtime snapshot.
		if nftErr == nil && reloadAttempted {
			nftErr = before.nft.checkCoverage(before.file)
		}
		if nftErr == nil && syncNeeded {
			nftErr = before.nft.checkCoverage(before.runtime)
		}
	}
	fileErr := tx.restoreConfig(ctx, before.config)
	if nftErr != nil {
		// Never reannounce routes without confirmed policy routing for both families.
		return errors.Join(nftErr, fileErr, tx.verify(ctx, before))
	}
	if reloadAttempted && fileErr == nil {
		reloadErr = tx.reload(ctx)
	}
	if syncNeeded {
		var current networks
		current, runtimeErr = tx.readRuntime(ctx, before.runtime)
		if runtimeErr == nil {
			runtimeErr = tx.syncRuntime(ctx, current, before.runtime, false)
		}
	}
	checkErr := tx.verify(ctx, before)

	return errors.Join(fileErr, reloadErr, runtimeErr, checkErr)
}

func (n networks) checkCoverage(routes networks) error {
	for i, set := range n {
		for _, p := range routes[i] {
			// nftCover merges siblings, so one interval must contain the entire prefix.
			idx := sort.Search(len(set), func(j int) bool {
				return cover.LastAddr(set[j]).Compare(p.Addr()) >= 0
			})
			if idx == len(set) || !set[idx].Contains(p.Addr()) || set[idx].Bits() > p.Bits() {
				return fmt.Errorf("%w: %s", errNftCoverage, p)
			}
		}
	}

	return nil
}

func (tx *transaction) restoreConfig(ctx context.Context, backup string) error {
	raw, err := fsio.ReadRegularBounded(tx.cfg.ConfPath, maxConfigBytes, false)
	if err != nil {
		return fmt.Errorf("read frr.conf before restore: %w", err)
	}
	if string(raw) == backup {
		return nil
	}

	return tx.writeConfig(ctx, backup)
}

func (tx *transaction) verify(ctx context.Context, want snapshot) error {
	raw, fileErr := fsio.ReadRegularBounded(tx.cfg.ConfPath, maxConfigBytes, false)
	if fileErr == nil && string(raw) != want.config {
		fileErr = fmt.Errorf("%w: frr.conf differs", errPostCheck)
	}
	runtime, runtimeErr := tx.readRuntime(ctx, want.runtime)
	if runtimeErr == nil && !runtime.equal(want.runtime) {
		runtimeErr = fmt.Errorf("%w: running BGP networks differ", errPostCheck)
	}
	var nftErr error
	if tx.cfg.UpdateNft {
		nftErr = tx.verifyNft(ctx, want.nft)
	}
	if err := errors.Join(fileErr, runtimeErr, nftErr, ctx.Err()); err != nil {
		return fmt.Errorf("verify transaction: %w", err)
	}

	return nil
}

func (n networks) equal(other networks) bool {
	for i, ps := range n {
		add, del := cover.PrefixDiff(ps, other[i])
		if len(add)+len(del) != 0 {
			return false
		}
	}

	return true
}

func (tx *transaction) verifyNft(ctx context.Context, want networks) error {
	got, err := tx.readNft(ctx)
	if err != nil {
		return err
	}
	for i, name := range [familyCount]string{tx.cfg.NftSetV4, tx.cfg.NftSetV6} {
		if !slices.Equal(got[i], cover.Aggregate(want[i])) {
			return fmt.Errorf("%w: nft set %s differs", errPostCheck, name)
		}
	}

	return nil
}

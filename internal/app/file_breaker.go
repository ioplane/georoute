package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/provenance"
)

type fileKey struct {
	readErr error
	digest  hash.Hash
	body    *os.File
	buffer  *bufio.Writer
	guard   *cover.FileBreaker
	path    string
	key     cover.BreakerKey
}

type fileKeys map[provenance.Policy]*fileKey

func (c *multiCycle) runFile(ctx context.Context, selected []string, version string) error {
	if err := validateFileTargetMode(c.flags.TargetMode); err != nil {
		return err
	}
	out := multiOutput{target: TargetFile}
	c.output.emit = out.stage
	var (
		batch baselineBatch
		keys  fileKeys
	)
	if c.flags.Breaker.Enabled {
		var err error
		batch, err = openBaselineBatch(&c.flags)
		if err != nil {
			return err
		}
		defer batch.close()
		keys = make(fileKeys)
		defer keys.close()
		c.output.emit = keys.emitter(&c.output, &out)
	}
	c.captureFile(&out)
	err := c.stageFile(ctx, func(file *os.File) error {
		out.startFile(file)
		if keys != nil {
			if openErr := keys.open(c, &batch, file); openErr != nil {
				return openErr
			}
		}
		if runErr := c.render(ctx, selected, version, &out); runErr != nil {
			return runErr
		}
		if checkErr := keys.evaluate(ctx, c, &batch, out.count4, out.covers); checkErr != nil {
			return checkErr
		}

		return c.finishCandidate(&out)
	}, func(file *os.File) error { return out.verifyFile(ctx, file) }, batch.beforeRename)
	if err != nil || c.flags.DryRun {
		return err
	}

	if err = persistBaselines(ctx, batch, fsio.SyncParent); err != nil {
		return err
	}
	if c.flags.control != nil {
		return c.flags.control.published(&c.flags, out.covers)
	}
	return nil
}

func (b *baselineBatch) refreshSeed(f *Flags) error {
	if b.pinned.expected().info != nil {
		return nil
	}
	// Collection may have created a shared cache parent. Recheck the original seed ancestor.
	next, err := openBaselineBatch(f)
	if err != nil {
		return err
	}
	old := b.dir
	*b = next
	if err = old.Close(); err != nil {
		return fmt.Errorf("close original seed ancestor: %w", err)
	}

	return nil
}

func (keys fileKeys) emitter(shards *shardOutput, out *multiOutput) func(provenance.Policy, netip.Prefix) error {
	return func(pol provenance.Policy, p netip.Prefix) error {
		if pol == provenance.PolicyBlock {
			return nil
		}
		// The shard merger emits all winning policies, even those excluded from the final union.
		if p.Addr().Is4() && (pol == "" || len(shards.filter) == 0 || shards.filter[pol]) {
			if err := keys[pol].add(p); err != nil {
				return err
			}
		}

		return out.stage(pol, p)
	}
}

func filePolicies() []provenance.Policy {
	return append([]provenance.Policy{""}, routablePolicies()...)
}

func (keys fileKeys) open(c *multiCycle, batch *baselineBatch, file *os.File) error {
	var root *os.Root
	if file != nil {
		var err error
		root, _, err = fsio.OpenParent(file.Name())
		if err != nil {
			return fmt.Errorf("pin file staging directory: %w", err)
		}
		defer fsio.CloseQuietly(root)
		if err = fsio.CheckSpillDir(root.Name()); err != nil {
			return fmt.Errorf("verify baseline spill directory: %w", err)
		}
	}
	cfg := c.flags.breakerThresholds()
	for _, pol := range filePolicies() {
		if pol == "" {
			cfg.Key.Policy = cover.BreakerPolicyAggregate
		} else {
			cfg.Key.Policy = string(pol)
		}
		name, err := cfg.Key.FileName()
		if err != nil {
			return fmt.Errorf("file baseline name: %w", err)
		}
		k := &fileKey{path: filepath.Join(batch.pinned.canonical, name), key: cfg.Key}
		keys[pol] = k
		if err = k.open(batch.dir, name, cfg, root); err != nil {
			return err
		}
	}

	return nil
}

func (k *fileKey) open(state *fsio.PrivateDir, name string, cfg cover.BreakerThresholds, root *os.Root) error {
	var source io.Reader
	prev, err := state.Open(name, cover.MaxBreakerBaselineBytes)
	switch {
	case err == nil:
		fsio.DisableReadAhead(prev)
		source = &baselineReader{file: prev}
	case !errors.Is(err, os.ErrNotExist):
		k.readErr = fmt.Errorf("%w: %w", cover.ErrBreakerCorruptBaseline, err)
	}
	k.guard = cover.NewFileBreaker(cfg, source)
	if root == nil {
		return nil
	}
	tmp := ".georoute-breaker-" + rand.Text()
	k.body, err = root.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL, fsio.SecretFileMode)
	if err != nil {
		return fmt.Errorf("create baseline spill: %w", err)
	}
	info, err := k.body.Stat()
	if err != nil {
		return fmt.Errorf("pin baseline spill: %w", err)
	}
	if err = fsio.RemoveStaged(root, tmp, info); err != nil {
		return fmt.Errorf("unlink baseline spill: %w", err)
	}
	k.digest = sha256.New()
	k.buffer = bufio.NewWriterSize(io.MultiWriter(&fsio.BaselineWriter{File: k.body}, k.digest), runBuffer)

	return nil
}

func (keys fileKeys) close() {
	for _, k := range keys {
		if k.body != nil {
			fsio.CloseQuietly(k.body)
		}
	}
}

func (k *fileKey) add(p netip.Prefix) error {
	dst := io.Discard
	if k.buffer != nil {
		dst = k.buffer
	}
	if err := k.guard.Add(p, dst); err != nil {
		return fmt.Errorf("compare file prefix: %w", err)
	}

	return nil
}

func (keys fileKeys) evaluate(ctx context.Context, c *multiCycle, batch *baselineBatch, count int,
	candidates ...targetCovers,
) error {
	var blocked error
	if count == 0 {
		blocked = cover.ErrEmptyCover
	}
	if keys == nil {
		return blocked
	}
	if err := batch.refreshSeed(&c.flags); err != nil {
		return err
	}
	batch.startCycle()
	for _, pol := range filePolicies() {
		k := keys[pol]
		d, err := k.evaluate(ctx, batch.recordedAt, batch.cycle)
		if err == nil && d.ColdStart && d.Changes.NextAddrCount.Sign() == 0 {
			continue
		}
		c.observeFile(k, pol, &d, candidates)
		recordBreaker(ctx, c.logger, c.metrics, k.path, d)
		if err != nil || !d.Allowed {
			blocked = errors.Join(blocked, fmt.Errorf("%w: %s: %s", errBreakerBlocked, k.path, d.TripReason), err)

			continue
		}
		if d.Changes.NextAddrCount.Sign() > 0 && k.buffer != nil {
			if err = k.buffer.Flush(); err != nil {
				return fmt.Errorf("flush baseline spill: %w", err)
			}
			batch.updates = append(batch.updates, baselineUpdate{
				stream: k, key: k.key, path: k.path, coldStart: d.ColdStart,
			})
		}
	}

	return errors.Join(blocked, batch.dir.Check())
}

func (k *fileKey) evaluate(ctx context.Context, now time.Time, cycle string) (cover.BreakerDecision, error) {
	if k.readErr != nil {
		return cover.BreakerDecision{Key: k.key, TripReason: cover.BreakerReasonForError(k.readErr)}, k.readErr
	}
	d, err := k.guard.Evaluate(ctx, now, cycle)
	if err != nil {
		return d, fmt.Errorf("evaluate file baseline: %w", err)
	}

	return d, nil
}

func (k *fileKey) write(ctx context.Context, file io.Writer, now time.Time, cycle string) error {
	head, tail, err := k.guard.FrameWithCycle(now, cycle)
	if err != nil {
		return fmt.Errorf("encode baseline metadata: %w", err)
	}
	if _, err = file.Write(head); err != nil {
		return fmt.Errorf("write baseline header: %w", err)
	}
	digest := sha256.New()
	dst := io.MultiWriter(file, digest)
	if err = copyCandidate(ctx, dst, k.body); err != nil {
		return fmt.Errorf("copy baseline spill: %w", err)
	}
	if !bytes.Equal(digest.Sum(nil), k.digest.Sum(nil)) {
		return fmt.Errorf("%w: changed baseline spill", fsio.ErrArtifact)
	}
	if _, err = file.Write(tail); err != nil {
		return fmt.Errorf("write baseline trailer: %w", err)
	}

	return nil
}

// Bound clean and dirty page cache across the four concurrent policy streams.
type baselineReader struct {
	file    *os.File
	pending int
}

func (r *baselineReader) Read(p []byte) (int, error) {
	n, err := r.file.Read(p)
	r.pending += n
	if r.pending >= outputWindow || err != nil {
		fsio.DropPages(r.file)
		r.pending = 0
	}
	if errors.Is(err, io.EOF) {
		return n, io.EOF
	}
	if err != nil {
		return n, fmt.Errorf("read baseline: %w", err)
	}

	return n, nil
}

func (c *multiCycle) captureFile(out *multiOutput) {
	if c.flags.control != nil {
		out.covers.policies = make(policyCovers)
		emit := c.output.emit
		c.output.emit = func(pol provenance.Policy, p netip.Prefix) error {
			if p.Addr().Is4() {
				if pol == "" {
					out.covers.v4 = append(out.covers.v4, p)
				} else if pol.Routable() && (len(c.output.filter) == 0 || c.output.filter[pol]) {
					out.covers.policies[pol] = append(out.covers.policies[pol], p)
				}
			}
			return emit(pol, p)
		}
	}
}

func (c *multiCycle) observeFile(k *fileKey, pol provenance.Policy, d *cover.BreakerDecision,
	candidates []targetCovers,
) {
	if c.flags.control != nil && len(candidates) == 1 {
		cfg := c.flags.breakerThresholds()
		cfg.Key = k.key
		d.Cover = candidates[0].v4
		if pol != "" {
			d.Cover = candidates[0].policies[pol]
		}
		c.flags.control.observe(cfg, nil, d, c.flags.DryRun)
	}
}

func (c *multiCycle) finishCandidate(out *multiOutput) error {
	if err := out.finishFile(c.logger, c.flags); err != nil {
		return err
	}
	if c.flags.control != nil && !c.flags.DryRun {
		return c.flags.control.consume()
	}
	return nil
}

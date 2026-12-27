package app

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net/netip"
	"os"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/provenance"
	"github.com/ioplane/georoute/internal/telemetry"
)

const (
	outputWindow = 1 << 20
	previewLines = 5
)

type multiOutput struct {
	lines   *bufio.Writer
	file    *os.File
	digest  hash.Hash
	target  string
	v4      []netip.Prefix
	v6      []netip.Prefix
	sample  []byte
	count4  int
	count6  int
	pending int
}

func (o *multiOutput) startFile(file *os.File) {
	o.file = file
	o.digest = sha256.New()
	var dst io.Writer = o.digest
	if file != nil {
		dst = io.MultiWriter(file, o.digest)
	}
	o.lines = bufio.NewWriterSize(dst, runBuffer)
}

func (o *multiOutput) stage(pol provenance.Policy, p netip.Prefix) error {
	if pol != "" {
		return nil
	}
	if err := cover.RejectZeroLength([]netip.Prefix{p}, "multi-source"); err != nil {
		return fmt.Errorf("validate merged prefix: %w", err)
	}
	if p.Addr().Is6() {
		o.count6++
		if o.target == TargetFRR || o.target == TargetGoBGPFeed {
			o.v6 = append(o.v6, p)
		}

		return nil
	}
	o.count4++
	if o.target != TargetFile {
		o.v4 = append(o.v4, p)

		return nil
	}
	line := o.lines.AvailableBuffer()
	if o.count4 > 1 {
		line = append(line, '\n')
	}
	line = p.AppendTo(line)
	if o.count4 <= previewLines {
		o.sample = append(o.sample, line...)
	}
	if _, err := o.lines.Write(line); err != nil {
		return fmt.Errorf("write CIDR: %w", err)
	}
	o.pending += len(line)
	if o.pending >= outputWindow {
		return o.flushFile(false)
	}

	return nil
}

func (o *multiOutput) flushFile(final bool) error {
	if err := o.lines.Flush(); err != nil {
		return fmt.Errorf("flush CIDRs: %w", err)
	}
	o.pending = 0
	if o.file == nil {
		return nil
	}
	// The candidate digest excludes the output terminator.
	if final {
		if _, err := o.file.WriteString("\n"); err != nil {
			return fmt.Errorf("terminate CIDR file: %w", err)
		}
	}
	if err := o.file.Sync(); err != nil {
		return fmt.Errorf("sync CIDRs: %w", err)
	}
	fsio.DropPages(o.file)

	return nil
}

func (o *multiOutput) finishFile(logger *slog.Logger, f Flags) error {
	if err := o.flushFile(true); err != nil {
		return err
	}
	telemetry.PrintSample(logger, "target-"+f.Target, string(o.sample), f.DryRun)
	logger.Info("target render summary",
		slog.String("target", f.Target),
		slog.String("mode", f.TargetMode),
		slog.Int("input_count", o.count4),
		slog.String("candidate_hash", hex.EncodeToString(o.digest.Sum(nil))))

	return nil
}

func (c *multiCycle) stageFile(ctx context.Context, render func(*os.File) error) error {
	if c.flags.ManifestOut != "" {
		return fmt.Errorf("%w: manifest requires a GoBGP feed", ErrInvalidStartup)
	}
	if c.flags.DryRun {
		return render(nil)
	}
	path := c.flags.TargetOutput
	if path != "" && path != TargetOutputStdout {
		dir, _, err := fsio.SplitParent(path)
		if err != nil {
			return fmt.Errorf("split target path: %w", err)
		}
		if err = fsio.CheckSpillDir(dir); err != nil {
			return fmt.Errorf("verify staging directory: %w", err)
		}
		if err = fsio.AtomicStream(ctx, path, render); err != nil {
			return fmt.Errorf("stage target file: %w", err)
		}

		return nil
	}

	// Stdout cannot be rolled back. Keep the candidate private until verification.
	dir, err := c.store.spillBase()
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, "georoute-cidrs-*")
	if err != nil {
		return fmt.Errorf("create stdout candidate: %w", err)
	}
	if err = fsio.RemoveTemp(os.Remove, file.Name()); err == nil {
		err = render(file)
	}
	if err == nil {
		err = copyCandidate(ctx, os.Stdout, file)
	}

	return errors.Join(err, file.Close())
}

func copyCandidate(ctx context.Context, dst io.Writer, file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat stdout candidate: %w", err)
	}
	fsio.DisableReadAhead(file)
	src := io.NewSectionReader(file, 0, info.Size())
	for left := info.Size(); left > 0; {
		if err = ctx.Err(); err != nil {
			return fmt.Errorf("publish stdout: %w", err)
		}
		n, copyErr := io.CopyN(dst, src, min(left, outputWindow))
		if copyErr != nil {
			return fmt.Errorf("write stdout: %w", copyErr)
		}
		fsio.DropPages(file)
		left -= n
	}

	return nil
}

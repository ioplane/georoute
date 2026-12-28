package cover

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net/netip"
	"time"
)

const (
	fileDiffBatch = 128
	fileLineBytes = 32
)

// FileBreaker compares sorted minimal IPv4 streams without retaining either cover.
type FileBreaker struct {
	readErr error
	reader  *bufio.Reader
	header  []byte
	old     []netip.Prefix
	newer   []netip.Prefix
	cfg     BreakerThresholds
	prev    fileCover
	next    fileCover
	common  uint64
	done    bool
}

type fileCover struct {
	digest hash.Hash
	last   netip.Prefix
	count  uint64
	size   int
}

// NewFileBreaker uses a nil reader for a missing baseline. Evaluate reports read errors.
func NewFileBreaker(cfg BreakerThresholds, baseline io.Reader) *FileBreaker {
	s := &FileBreaker{cfg: cfg, prev: fileCover{digest: sha256.New()}, next: fileCover{digest: sha256.New()}}
	if baseline != nil {
		s.reader = bufio.NewReader(io.LimitReader(baseline, MaxBreakerBaselineBytes+1))
		s.readErr = s.start()
	}

	return s
}

func (s *FileBreaker) start() error {
	head, err := s.reader.ReadSlice('[')
	if err != nil {
		return fmt.Errorf("read baseline header: %w", err)
	}
	s.header = bytes.Clone(head)

	return s.advance()
}

// The only variable-length field is the prefix array. Check its exact spelling one entry at a time.
func (s *FileBreaker) advance() error {
	quote, err := s.reader.ReadByte()
	if err != nil {
		return fmt.Errorf("read prefix delimiter: %w", err)
	}
	if quote == ']' && s.prev.last.IsValid() {
		s.done = true

		return nil
	}
	if s.prev.last.IsValid() {
		if quote != ',' {
			return ErrBreakerCorruptBaseline
		}
		quote, err = s.reader.ReadByte()
		if err != nil {
			return fmt.Errorf("read prefix quote: %w", err)
		}
	}
	if quote != '"' {
		return ErrBreakerCorruptBaseline
	}
	token, err := s.reader.ReadSlice('"')
	if err != nil {
		return fmt.Errorf("read baseline prefix: %w", err)
	}
	raw := string(token[:len(token)-1])
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return fmt.Errorf("parse baseline prefix: %w", err)
	}
	if p.String() != raw {
		return ErrBreakerCorruptBaseline
	}

	return s.prev.add(p, io.Discard)
}

func (c *fileCover) add(p netip.Prefix, dst io.Writer) error {
	if !p.Addr().Is4() {
		return ErrBreakerFamilyMismatch
	}
	if p.Bits() == 0 {
		return ErrInvalidPrefix
	}
	if !isOrderedMinimalPrefix(c.last, p) {
		return fmt.Errorf("%w: file prefix %s", ErrNonMinimalCover, p)
	}
	var buf [fileLineBytes]byte
	line := buf[:0]
	if c.last.IsValid() {
		line = append(line, '\n')
	}
	line = p.AppendTo(line)
	if _, err := c.digest.Write(line); err != nil {
		return fmt.Errorf("hash file cover: %w", err)
	}
	body := buf[:0]
	if c.last.IsValid() {
		body = append(body, ',')
	}
	body = append(body, '"')
	body = p.AppendTo(body)
	body = append(body, '"')
	c.size += len(body)
	if c.size > MaxBreakerBaselineBytes {
		return fmt.Errorf("%w: file cover exceeds baseline limit", ErrBreakerCorruptBaseline)
	}
	if _, err := dst.Write(body); err != nil {
		return fmt.Errorf("stage baseline prefix: %w", err)
	}
	c.count += uint64(1) << (ipv4Bits - p.Bits())
	c.last = p

	return nil
}

// Add stages one canonical JSON array entry and matches it against the previous cover.
func (s *FileBreaker) Add(p netip.Prefix, body io.Writer) error {
	if err := s.next.add(p, body); err != nil {
		return err
	}
	end := LastAddr(p)
	for s.reader != nil && s.readErr == nil && !s.done && !end.Less(s.prev.last.Addr()) {
		old := s.prev.last
		if old.Overlaps(p) {
			if err := s.match(old, p); err != nil {
				return err
			}
		}
		if end.Less(LastAddr(old)) {
			break
		}
		s.readErr = s.advance()
	}

	return nil
}

func (s *FileBreaker) match(old, next netip.Prefix) error {
	s.old = append(s.old, old)
	s.newer = append(s.newer, next)
	if len(s.old) == fileDiffBatch {
		return s.flush()
	}

	return nil
}

// Each overlapping pair contributes a disjoint intersection, even if one CIDR spans batches.
// Diff deduplicates repeated parents. Only the intersection count is additive across batches.
func (s *FileBreaker) flush() error {
	d, err := Diff(s.old, s.newer)
	if err != nil {
		return err
	}
	s.common += d.UnchangedCount.Uint64()
	s.old, s.newer = s.old[:0], s.newer[:0]

	return nil
}

func (s *FileBreaker) previous(ctx context.Context) (*BreakerBaseline, error) {
	for s.readErr == nil && !s.done {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("read remaining baseline: %w", err)
		}
		s.readErr = s.advance()
	}
	if s.readErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrBreakerCorruptBaseline, s.readErr)
	}
	tail, err := s.reader.ReadSlice('}')
	if err != nil {
		return nil, fmt.Errorf("%w: baseline trailer: %w", ErrBreakerCorruptBaseline, err)
	}
	meta := append(append(s.header, ']'), tail...)
	if _, err = s.reader.ReadByte(); !errors.Is(err, io.EOF) {
		return nil, errors.Join(ErrBreakerCorruptBaseline, err)
	}
	if len(meta)+s.prev.size > MaxBreakerBaselineBytes {
		return nil, ErrBreakerCorruptBaseline
	}

	return s.checkMetadata(meta)
}

func (s *FileBreaker) checkMetadata(meta []byte) (*BreakerBaseline, error) {
	var wire breakerBaselineWire
	if err := json.Unmarshal(meta, &wire); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBreakerCorruptBaseline, err)
	}
	key := BreakerKey{
		Country: wire.Country, Target: wire.Target, Instance: wire.Instance, Family: wire.Family, Policy: wire.Policy,
	}
	if err := matchBreakerKey(key, s.cfg.Key); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBreakerCorruptBaseline, err)
	}
	at, err := time.Parse(time.RFC3339, wire.RecordedAt)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBreakerCorruptBaseline, err)
	}
	if err = validateBreakerTime(at); err != nil {
		return nil, err
	}
	base := s.prev.metadata(s.cfg.Key, at)
	if wire.CycleID != "" && !cyclePattern.MatchString(wire.CycleID) {
		return nil, ErrBreakerCorruptBaseline
	}
	base.CycleID = wire.CycleID
	want, err := base.encode()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(meta, want) {
		return nil, ErrBreakerCorruptBaseline
	}

	return base, nil
}

func (c *fileCover) metadata(key BreakerKey, at time.Time) *BreakerBaseline {
	return &BreakerBaseline{
		Key: key, SchemaVersion: BreakerBaselineSchemaVersion, RecordedAt: at.UTC().Truncate(time.Second),
		AddrCount: new(big.Int).SetUint64(c.count), CoverSHA256: hex.EncodeToString(c.digest.Sum(nil)),
		Prefixes: []netip.Prefix{},
	}
}

// Frame returns the canonical bytes around the staged prefix array for the commit timestamp.
func (s *FileBreaker) Frame(at time.Time) ([]byte, []byte, error) {
	return s.FrameWithCycle(at, "")
}

// FrameWithCycle binds streamed baseline metadata to the same cycle as the other keys.
func (s *FileBreaker) FrameWithCycle(at time.Time, cycle string) ([]byte, []byte, error) {
	if cycle != "" && !cyclePattern.MatchString(cycle) {
		return nil, nil, ErrBreakerCorruptBaseline
	}
	if s.next.count == 0 {
		return nil, nil, ErrEmptyCover
	}
	base := s.next.metadata(s.cfg.Key, at)
	base.CycleID = cycle
	if err := validateBreakerTime(base.RecordedAt); err != nil {
		return nil, nil, err
	}
	raw, err := base.encode()
	if err != nil {
		return nil, nil, err
	}
	i := bytes.IndexByte(raw, '[')
	if i < 0 || len(raw)+s.next.size > MaxBreakerBaselineBytes {
		return nil, nil, fmt.Errorf("%w: invalid file baseline size", ErrBreakerCorruptBaseline)
	}

	return raw[:i+1], raw[i+1:], nil
}

// Evaluate returns exact counts and ratios. Prefix slices stay on disk.
func (s *FileBreaker) Evaluate(ctx context.Context, now time.Time, cycle string) (BreakerDecision, error) {
	if err := s.cfg.Validate(); err != nil {
		return rejectBreaker(s.cfg.Key, err)
	}
	if s.cfg.Key.Target != BreakerTargetFile || s.cfg.Key.Family != FamilyIPv4 {
		return rejectBreaker(s.cfg.Key, ErrInvalidBreakerKey)
	}
	var (
		prev *BreakerBaseline
		err  error
	)
	if s.reader != nil {
		prev, err = s.previous(ctx)
		if err != nil {
			return rejectBreaker(s.cfg.Key, err)
		}
	}
	if s.next.count != 0 {
		if _, _, err = s.FrameWithCycle(now, cycle); err != nil {
			return rejectBreaker(s.cfg.Key, err)
		}
	}
	if err = s.flush(); err != nil {
		return rejectBreaker(s.cfg.Key, err)
	}
	if s.common > min(s.prev.count, s.next.count) {
		return rejectBreaker(s.cfg.Key, ErrOracleMismatch)
	}
	d, err := finishChanges(Changes{
		PrevAddrCount:    new(big.Int).SetUint64(s.prev.count),
		NextAddrCount:    new(big.Int).SetUint64(s.next.count),
		AddedAddrCount:   new(big.Int).SetUint64(s.next.count - s.common),
		RemovedAddrCount: new(big.Int).SetUint64(s.prev.count - s.common),
		DropRatio:        new(big.Rat),
	})
	if err != nil {
		return rejectBreaker(s.cfg.Key, err)
	}

	return s.cfg.decide(prev, nil, d, now), nil
}

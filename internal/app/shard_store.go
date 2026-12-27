package app

import (
	"bufio"
	"bytes"
	"container/heap"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"

	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/provenance"
	"github.com/ioplane/georoute/internal/providers"
)

const (
	dryRows           = 256 << 10
	runRows           = 64 << 10
	runBuffer         = 32 << 10
	maxRunBudgetBytes = 8 * 1024 * 1024
	maxRuns           = maxRunBudgetBytes / runBuffer

	addrEnd   = 17
	asnOffset = 18
	idOffset  = 22
	auxOffset = 24
)

const (
	routeID uint16 = iota
	vrpID
	blockID
	countID
	firstObservationID
)

// The sort key includes the family so mapped storage never interleaves IPv4 and IPv6.
// Layout: family, address, length, ASN, template ID, maxLength or source specificity.
type shardRow [auxOffset + 1]byte

func packRow(p netip.Prefix, asn uint32, id uint16, aux byte) shardRow {
	var row shardRow
	if p.Addr().Is6() {
		row[0] = 1
	}
	addr := p.Addr().As16()
	copy(row[1:addrEnd], addr[:])
	row[addrEnd] = byte(p.Bits() & math.MaxUint8)
	binary.BigEndian.PutUint32(row[asnOffset:], asn)
	binary.BigEndian.PutUint16(row[idOffset:], id)
	row[auxOffset] = aux

	return row
}

func (r shardRow) addr() netip.Addr {
	addr := netip.AddrFrom16([16]byte(r[1:addrEnd]))
	if r[0] == 0 {
		return addr.Unmap()
	}

	return addr
}

func (r shardRow) prefix() netip.Prefix {
	return netip.PrefixFrom(r.addr(), int(r[addrEnd]))
}

func compareRows(a, b shardRow) int {
	return bytes.Compare(a[:], b[:])
}

type shardStore struct {
	ids       map[provenance.Observation]uint16
	root      *os.Root
	base      string
	dir       string
	templates []provenance.Observation
	rows      []shardRow
	runs      runQueue
	window    dryWindow
	dryRun    bool
}

func (s *shardStore) observe(ctx context.Context, o provenance.Observation) error {
	p, asn, bits := o.Prefix, o.OriginASN, o.SourceBits
	o.Prefix, o.OriginASN, o.SourceBits = netip.Prefix{}, 0, 0
	id, ok := s.ids[o]
	if !ok {
		if s.ids == nil {
			s.ids = make(map[provenance.Observation]uint16)
			s.templates = make([]provenance.Observation, firstObservationID)
		}
		next := len(s.templates)
		if next > math.MaxUint16 {
			return fmt.Errorf("%w: too many observation templates", providers.ErrFormat)
		}
		id = uint16(next)
		s.ids[o] = id
		s.templates = append(s.templates, o)
	}

	return s.add(ctx, packRow(p, asn, id, bits))
}

func (s *shardStore) add(ctx context.Context, row shardRow) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("stage shard: %w", err)
	}
	if s.dryRun {
		s.addDry(row, dryRows)

		return nil
	}
	if len(s.rows) == runRows {
		if err := s.spill(ctx); err != nil {
			return err
		}
	}
	s.rows = append(s.rows, row)

	return nil
}

// Dry runs select the next sorted window by replaying the pinned inputs.
// Count ties at the upper bound so a repeated row cannot stall the cursor.
type dryWindow struct {
	ties    int
	after   shardRow
	through shardRow
	trimmed bool
}

func (s *shardStore) addDry(row shardRow, limit int) {
	w := &s.window
	if compareRows(row, w.after) <= 0 {
		return
	}
	if w.trimmed && compareRows(row, w.through) >= 0 {
		if row == w.through {
			w.ties++
		}

		return
	}
	s.rows = append(s.rows, row)
	if len(s.rows) < limit+limit {
		return
	}
	slices.SortFunc(s.rows, compareRows)
	last := s.rows[limit-1]
	if last != w.through {
		w.ties = 0
	}
	w.through, w.trimmed = last, true
	for _, extra := range s.rows[limit:] {
		if extra == last {
			w.ties++
		}
	}
	s.rows = s.rows[:limit]
}

func (s *shardStore) nextWindow() bool {
	if !s.window.trimmed {
		return false
	}
	s.window = dryWindow{after: s.window.through}
	s.rows = s.rows[:0]

	return true
}

func (s *shardStore) spill(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("spill canceled: %w", err)
	}
	if s.dryRun {
		return fmt.Errorf("%w: disk spill disabled during dry-run", providers.ErrConfig)
	}
	if len(s.runs) >= maxRuns {
		return fmt.Errorf("%w: sorted run buffer budget exceeded", providers.ErrFormat)
	}
	if s.root == nil {
		if err := s.openSpillDir(); err != nil {
			return err
		}
	}
	slices.SortFunc(s.rows, compareRows)
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("sort shard: %w", err)
	}
	file, err := s.root.OpenFile("run-"+rand.Text(), os.O_RDWR|os.O_CREATE|os.O_EXCL, fsio.SecretFileMode)
	if err != nil {
		return fmt.Errorf("create shard run: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		return errors.Join(fmt.Errorf("pin shard run: %w", err), file.Close())
	}
	run := &sortedRun{file: file, info: info, left: len(s.rows)}
	if err = run.write(ctx, s.rows); err != nil {
		return errors.Join(err, run.close(s.root))
	}
	s.runs = append(s.runs, run)
	s.rows = s.rows[:0]

	return nil
}

func (s *shardStore) openSpillDir() error {
	dir, err := s.spillBase()
	if err != nil {
		return err
	}
	path, err := os.MkdirTemp(dir, "georoute-shards-*")
	if err != nil {
		return fmt.Errorf("create shard directory: %w", err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return fmt.Errorf("pin shard directory: %w", err)
	}
	s.root, s.dir = root, path

	return nil
}

func (s *shardStore) spillBase() (string, error) {
	base := s.base
	if base == "" {
		base = os.TempDir()
	}
	dir, err := providers.ResolveCacheDir(base)
	if err != nil {
		return "", fmt.Errorf("resolve spill directory: %w", err)
	}
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create spill parent: %w", err)
	}
	if err = fsio.CheckSpillDir(dir); err != nil {
		return "", fmt.Errorf("verify spill directory: %w", err)
	}

	return dir, nil
}

type sortedRun struct {
	file   *os.File
	reader *bufio.Reader
	info   os.FileInfo
	hash   hash.Hash
	digest []byte
	size   int64
	left   int
	head   shardRow
}

func (r *sortedRun) write(ctx context.Context, rows []shardRow) error {
	h := sha256.New()
	w := bufio.NewWriterSize(io.MultiWriter(r.file, h), runBuffer)
	for i := range rows {
		if w.Available() < len(rows[i]) {
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("write shard run: %w", err)
			}
		}
		if _, err := w.Write(rows[i][:]); err != nil {
			return fmt.Errorf("write shard run: %w", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("flush shard run: %w", err)
	}
	if err := w.Flush(); err != nil {
		return fmt.Errorf("flush shard run: %w", err)
	}
	if err := r.file.Sync(); err != nil {
		return fmt.Errorf("sync shard run: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("sync shard run: %w", err)
	}
	fsio.DropPages(r.file)
	fsio.DisableReadAhead(r.file)
	r.digest = h.Sum(nil)
	r.hash = sha256.New()
	r.size = int64(len(rows)) * int64(len(r.head))
	if err := r.checkSize(); err != nil {
		return err
	}
	if _, err := r.file.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind shard run: %w", err)
	}
	r.reader = bufio.NewReaderSize(io.TeeReader(r.file, r.hash), runBuffer)

	return r.advance()
}

func (r *sortedRun) checkSize() error {
	info, err := r.file.Stat()
	if err != nil {
		return fmt.Errorf("stat shard run: %w", err)
	}
	if info.Size() != r.size {
		return fmt.Errorf("%w: shard size %d, expected %d", providers.ErrFormat, info.Size(), r.size)
	}

	return nil
}

func (r *sortedRun) advance() error {
	if r.reader.Buffered() < len(r.head) {
		fsio.DropPages(r.file)
	}
	if _, err := io.ReadFull(r.reader, r.head[:]); err != nil {
		return fmt.Errorf("read shard run: %w", err)
	}
	r.left--

	return nil
}

func (r *sortedRun) close(root *os.Root) error {
	fsio.DropPages(r.file)
	removeErr := fsio.RemoveStaged(root, filepath.Base(r.file.Name()), r.info)
	if err := errors.Join(removeErr, r.file.Close()); err != nil {
		return fmt.Errorf("remove shard run: %w", err)
	}

	return nil
}

type runQueue []*sortedRun

func (q *runQueue) Len() int           { return len(*q) }
func (q *runQueue) Less(i, j int) bool { return compareRows((*q)[i].head, (*q)[j].head) < 0 }
func (q *runQueue) Swap(i, j int)      { (*q)[i], (*q)[j] = (*q)[j], (*q)[i] }

func (q *runQueue) Push(x any) {
	if r, ok := x.(*sortedRun); ok {
		*q = append(*q, r)
	}
}

func (q *runQueue) Pop() any {
	last := len(*q) - 1
	r := (*q)[last]
	(*q)[last] = nil
	*q = (*q)[:last]

	return r
}

func (s *shardStore) scanMemory(ctx context.Context, visit func(shardRow) error) error {
	slices.SortFunc(s.rows, compareRows)
	for i := range len(s.rows) + s.window.ties {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("memory merge canceled: %w", err)
		}
		row := s.window.through
		if i < len(s.rows) {
			row = s.rows[i]
		}
		if err := visit(row); err != nil {
			return fmt.Errorf("merge memory shard: %w", err)
		}
	}

	return nil
}

func (s *shardStore) scan(ctx context.Context, visit func(shardRow) error) error {
	if len(s.runs) == 0 {
		return s.scanMemory(ctx, visit)
	}
	if len(s.rows) != 0 {
		if err := s.spill(ctx); err != nil {
			return err
		}
	}
	s.rows = nil
	heap.Init(&s.runs)
	for len(s.runs) != 0 {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("shard merge canceled: %w", err)
		}
		r := s.runs[0]
		if err := visit(r.head); err != nil {
			return fmt.Errorf("merge disk shard: %w", err)
		}
		if err := s.next(r); err != nil {
			return err
		}
	}

	return nil
}

func (s *shardStore) next(r *sortedRun) error {
	if r.left != 0 {
		if err := r.advance(); err != nil {
			return err
		}
		heap.Fix(&s.runs, 0)

		return nil
	}
	if _, err := r.reader.ReadByte(); !errors.Is(err, io.EOF) {
		if err != nil {
			return fmt.Errorf("read shard end: %w", err)
		}

		return fmt.Errorf("%w: trailing shard bytes", providers.ErrFormat)
	}
	if err := r.checkSize(); err != nil {
		return err
	}
	if !bytes.Equal(r.digest, r.hash.Sum(nil)) {
		return fmt.Errorf("%w: shard checksum mismatch", providers.ErrFormat)
	}
	heap.Pop(&s.runs)

	return r.close(s.root)
}

func (s *shardStore) close() error {
	if s.root == nil {
		return nil
	}
	var err error
	for _, r := range s.runs {
		err = errors.Join(err, r.close(s.root))
	}
	err = errors.Join(err, fsio.RemoveStagedDir(s.root), s.root.Close())
	s.runs, s.root = nil, nil

	return err
}

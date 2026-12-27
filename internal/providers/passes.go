package providers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/provenance"
)

// Passes owns a single cycle's validated files and synchronous row consumers.
// The owner must check Close on all exit paths.
type Passes struct {
	KeepASN   func(uint32, string) bool
	Observe   func(provenance.Observation) error
	Route     func(provenance.DFZRoute) error
	classes   map[uint32]uint8
	resolve   *Snapshot
	initial   map[string]pinnedFile
	files     []pinnedFile
	skipped   int
	replaying bool
	Strict    bool
}

type pinnedFile struct {
	info      os.FileInfo
	parse     func(*io.SectionReader) error
	cleanup   func() error
	path      string
	digest    []byte
	remote    bool
	published bool
	recheck   bool
}

// Close releases temporary snapshots without removing local files or cached blobs.
func (p *Passes) Close() error {
	var err error
	for i := range p.files {
		if cleanup := p.files[i].cleanup; cleanup != nil {
			err = errors.Join(err, cleanup())
			p.files[i].cleanup = nil
		}
	}

	return err
}

// PinCache binds a fallback to the exact file and compressed bytes used by its decoder.
func (p *Passes) PinCache(path string, info os.FileInfo, digest []byte) error {
	if p == nil {
		return fmt.Errorf("%w: missing cache snapshot owner", ErrConfig)
	}
	pin := pinnedFile{path: path, info: info, digest: digest}
	if err := pin.check(false); err != nil {
		return err
	}
	p.files = append(p.files, pin)

	return nil
}

// ReserveLocal fixes the bytes and identity before the first adapter starts.
// Remote artifacts use their download or cache digest instead.
func (f *Fetcher) ReserveLocal(ctx context.Context, paths ...string) error {
	if f.Passes == nil {
		return fmt.Errorf("%w: missing snapshot owner", ErrConfig)
	}
	if f.Passes.initial == nil {
		f.Passes.initial = make(map[string]pinnedFile)
	}
	for _, path := range paths {
		if path == "" || isHTTPURL(path) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("reserve source: %w", err)
		}
		if _, ok := f.Passes.initial[path]; ok {
			continue
		}
		pin, err := reserveFile(path, f.effectiveMaxBytes())
		if err != nil {
			return err
		}
		f.Passes.initial[path] = pin
	}

	return nil
}

func reserveFile(path string, limit int64) (pinnedFile, error) {
	if !localPath(path) {
		return pinnedFile{}, fmt.Errorf("%w: invalid source URL", ErrConfig)
	}
	file, err := OpenReadNoFollow(path)
	if err != nil {
		return pinnedFile{}, err
	}
	defer closeQuietly(file)
	info, err := file.Stat()
	if err != nil {
		return pinnedFile{}, fmt.Errorf("%w: stat source: %w", ErrDownload, err)
	}
	if info.Size() > limit {
		return pinnedFile{}, fmt.Errorf("%w: oversized snapshot", ErrFormat)
	}
	digest, err := snapshotHash(file, info.Size())
	if err != nil {
		return pinnedFile{}, err
	}

	return pinnedFile{path: path, info: info, digest: digest}, nil
}

func (f *Fetcher) pin(ctx context.Context, spec RequestSpec) error {
	pin := pinnedFile{parse: spec.Validate, remote: isHTTPURL(spec.URLOrPath)}
	before := f.Passes.skipped
	spec.pinned = &pin
	path, cleanup, err := f.Open(ctx, spec)
	if err != nil {
		return err
	}
	pin.path = path
	initial, reserved := f.Passes.initial[path]
	if reserved && (!initial.same(pin.info) || !bytes.Equal(initial.digest, pin.digest)) {
		return errors.Join(fmt.Errorf("%w: source changed before first parse", ErrFormat), cleanup())
	}
	if reserved || pin.published {
		err = pin.checkPath()
	} else {
		// A cold publication may reuse another request's pre-existing blob.
		err = pin.check(false)
	}
	if err != nil {
		return errors.Join(err, cleanup())
	}
	pin.cleanup = cleanup
	pin.published = true
	pin.recheck = before != f.Passes.skipped
	f.Passes.files = append(f.Passes.files, pin)

	return nil
}

func (spec RequestSpec) validateFile(file *os.File, info os.FileInfo) error {
	if spec.Validate == nil {
		return nil
	}
	r := io.NewSectionReader(file, 0, info.Size())
	if spec.pinned == nil {
		return spec.Validate(r)
	}
	digest, err := parseSnapshot(r, spec.Validate)
	if err != nil {
		return err
	}
	spec.pinned.info, spec.pinned.digest = info, digest

	return nil
}

func parseSnapshot(r *io.SectionReader, parse func(*io.SectionReader) error) ([]byte, error) {
	reader := newBlobReader(r)
	if err := reader.parse(parse); err != nil {
		return nil, err
	}
	if !reader.complete() {
		return nil, fmt.Errorf("%w: incomplete snapshot read", ErrFormat)
	}

	return reader.digest.Sum(nil), nil
}

func snapshotHash(file *os.File, size int64) ([]byte, error) {
	defer fsio.DropPages(file)
	h := sha256.New()
	n, err := io.Copy(h, io.NewSectionReader(file, 0, size))
	if err != nil {
		return nil, fmt.Errorf("%w: hash snapshot: %w", ErrDownload, err)
	}
	if n != size {
		return nil, fmt.Errorf("%w: truncated snapshot", ErrFormat)
	}

	return h.Sum(nil), nil
}

// ResolveASNs revisits only feeds with skipped classifications. A later
// country row or catalog entry may have selected the same origin.
func (p *Passes) ResolveASNs(ctx context.Context, dst *Snapshot) error {
	p.resolve = dst
	defer func() { p.resolve = nil }()

	return p.verify(ctx, true)
}

// Replay reuses the original format and source selection without another request.
func (p *Passes) Replay(ctx context.Context) error {
	p.replaying = true
	defer func() { p.replaying = false }()

	return p.verify(ctx, true)
}

// Verify checks all paths again before dispatch without invoking consumers.
func (p *Passes) Verify(ctx context.Context) error {
	return p.verify(ctx, false)
}

func (p *Passes) verify(ctx context.Context, replay bool) error {
	for i := range p.files {
		if p.resolve != nil && !p.files[i].recheck {
			continue
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("replay canceled: %w", err)
		}
		if err := p.files[i].check(replay); err != nil {
			return err
		}
	}

	return nil
}

func (p *pinnedFile) check(replay bool) error {
	file, err := OpenReadNoFollow(p.path)
	if err != nil {
		return err
	}
	defer closeQuietly(file)
	defer fsio.DropPages(file)
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("%w: stat snapshot: %w", ErrDownload, err)
	}
	if info.Size() != p.info.Size() || ((p.published || !p.remote) && !p.same(info)) {
		return fmt.Errorf("%w: source identity changed", ErrFormat)
	}
	var digest []byte
	if replay && p.parse != nil {
		digest, err = parseSnapshot(io.NewSectionReader(file, 0, info.Size()), p.parse)
		if err != nil && p.remote {
			return replayError(err)
		}
	} else {
		digest, err = snapshotHash(file, info.Size())
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(p.digest, digest) {
		return fmt.Errorf("%w: snapshot SHA-256 mismatch", ErrFormat)
	}
	p.info = info

	return p.checkPath()
}

func replayError(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("replay interrupted: %w", context.Canceled)
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("replay interrupted: %w", context.DeadlineExceeded)
	default:
		return remoteValidationError(err)
	}
}

func (p *pinnedFile) same(info os.FileInfo) bool {
	return os.SameFile(p.info, info) && p.info.ModTime().Equal(info.ModTime()) && p.info.Size() == info.Size()
}

func (p *pinnedFile) checkPath() error {
	file, err := OpenReadNoFollow(p.path)
	if err != nil {
		return err
	}
	defer closeQuietly(file)
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("%w: verify snapshot: %w", ErrDownload, err)
	}
	if !p.same(info) {
		return fmt.Errorf("%w: source replaced during read", ErrFormat)
	}

	return nil
}

// NewStreamSnapshot sends rows to passes, or collects them for a single-pass caller.
func NewStreamSnapshot(passes *Passes) *Snapshot {
	s := NewSnapshot()
	s.passes = passes

	return s
}

// Adapters with multiple files share a destination only during discovery.
func snapshotParser(dst *Snapshot, parse func(io.Reader, *Snapshot) error) func(io.Reader) error {
	passes := dst.passes

	return func(r io.Reader) error {
		if dst == nil {
			return parse(r, NewStreamSnapshot(passes))
		}
		err := parse(r, dst)
		dst = nil

		return err
	}
}

// MaxSelectedASNs bounds retained multi-source metadata per selection.
const MaxSelectedASNs = 128 << 10

// Keep only a class byte until replay reveals which foreign origins overlap
// the final envelope. Full metadata remains subject to KeepASN.
func providerClasses() [9]provenance.ProviderType {
	return [...]provenance.ProviderType{
		provenance.ProviderUnknown, provenance.ProviderISP, provenance.ProviderMobile,
		provenance.ProviderEnterprise, provenance.ProviderEducation, provenance.ProviderHosting,
		provenance.ProviderCloud, provenance.ProviderCDN, provenance.ProviderVPN,
	}
}

// Class returns the classification across all strict inputs, including unselected ASNs.
func (p *Passes) Class(asn uint32) provenance.ProviderType {
	return providerClasses()[p.classes[asn]]
}

func (p *Passes) recordClass(asn uint32, meta ASNMeta) error {
	if p == nil || !p.Strict || p.replaying {
		return nil
	}
	if !meta.ProviderConflict && (meta.Provider == "" || meta.Provider == provenance.ProviderUnknown) {
		return nil
	}
	if meta.ConflictsWith(ASNMeta{Provider: p.Class(asn)}) {
		return fmt.Errorf("%w: conflicting provider for ASN %d", ErrFormat, asn)
	}
	if p.classes[asn] != 0 {
		return nil
	}
	const maxClasses = 1 << 20
	if len(p.classes) >= maxClasses {
		return fmt.Errorf("%w: ASN classification limit exceeded", ErrFormat)
	}
	if p.classes == nil {
		p.classes = make(map[uint32]uint8)
	}
	classes := providerClasses()
	for id := range uint8(len(classes)) {
		if classes[id] == meta.Provider {
			p.classes[asn] = id

			return nil
		}
	}

	return fmt.Errorf("%w: unknown provider for ASN %d", ErrFormat, asn)
}

func (s *Snapshot) recordStreamASN(asn uint32, meta ASNMeta) error {
	if asn == 0 {
		return nil
	}
	if s.passes == nil || s.passes.KeepASN == nil {
		s.RecordASNInfo(asn, meta)

		return nil
	}
	if err := s.passes.recordClass(asn, meta); err != nil {
		return err
	}
	s.seenASN = true
	if s.passes.replaying {
		return nil
	}
	if !s.passes.KeepASN(asn, meta.Country) {
		if meta.Provider != "" && meta.Provider != provenance.ProviderUnknown {
			s.passes.skipped++
		}

		return nil
	}
	if s.passes.resolve != nil {
		return s.passes.resolve.recordCompactASN(asn, meta)
	}

	return s.recordCompactASN(asn, meta)
}

func (s *Snapshot) recordCompactASN(asn uint32, meta ASNMeta) error {
	// Classification has already consumed the organization and domain.
	meta.Org, meta.Domain = "", ""
	if cur := s.ASNs[asn]; cur.Country == meta.Country {
		meta.Country = cur.Country
	} else {
		meta.Country = strings.Clone(meta.Country)
	}
	s.RecordASNInfo(asn, meta)

	return s.CheckSelection()
}

// CheckSelection bounds both individual feeds and combined metadata.
func (s *Snapshot) CheckSelection() error {
	if len(s.ASNs) > MaxSelectedASNs || len(s.additionalCountries) > MaxSelectedASNs {
		return fmt.Errorf("%w: selected ASN metadata limit exceeded", ErrFormat)
	}

	return nil
}

// Observe stages a validated observation in the current pass.
func (s *Snapshot) Observe(o provenance.Observation) error {
	if s.passes == nil {
		s.Observations = append(s.Observations, o)

		return nil
	}
	s.observed++
	if s.passes.resolve != nil {
		return nil
	}

	return s.passes.Observe(o)
}

func (s *Snapshot) observationCount() int {
	return len(s.Observations) + s.observed
}

// Route reports a usable route before any envelope filtering.
func (s *Snapshot) Route(route provenance.DFZRoute) error {
	if s.passes == nil {
		s.DFZRoutes = append(s.DFZRoutes, route)

		return nil
	}
	s.routes++

	return s.passes.Route(route)
}

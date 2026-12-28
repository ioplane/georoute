package providers

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/sourcehttp"
)

const (
	cacheRecordSize = 2 * sha256.Size
	// CacheLockName serializes publication and rollback of blobs shared by request keys.
	CacheLockName = ".georoute-cache.lock"
)

var errCacheMiss = errors.New("cache reference not found")

// ResolveCacheDir rejects symlinks before constructing any cache file names.
func ResolveCacheDir(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("%w: file downloads require a sources cache directory", ErrConfig)
	}
	if !localPath(path) {
		return "", fmt.Errorf("%w: invalid cache directory", ErrConfig)
	}
	// Walk the original components with O_NOFOLLOW, including those before "..".
	dir, err := openDirectory(path)
	if err == nil {
		closeQuietly(dir)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%w: inspect cache directory: %w", ErrDownload, err)
	}
	resolved, err := fsio.CanonicalPath(path)
	if err != nil {
		return "", fmt.Errorf("%w: resolve cache directory: %w", ErrDownload, err)
	}

	return resolved, nil
}

// Each request points to an immutable content digest. Only the reference carries
// freshness, so sharing identical bytes cannot extend another source's TTL.
func requestPath(dir string, u *url.URL, spec RequestSpec) (string, error) {
	params, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", fmt.Errorf("%w: malformed source query", ErrConfig)
	}
	credentials := make(url.Values)
	for key, values := range params {
		if credentialParam(key) {
			credentials[key] = values
			delete(params, key)
		}
	}
	fingerprint, err := spec.credentialFingerprint(credentials, u.User)
	if err != nil {
		return "", err
	}
	origin := *u
	origin.Host = strings.ToLower(origin.Host)
	if origin.Scheme == "https" {
		origin.Host = strings.TrimSuffix(origin.Host, ":443")
	}
	origin.User = nil
	origin.Fragment = ""
	origin.ForceQuery = false
	origin.RawQuery = params.Encode()
	if origin.Path == "" {
		origin.Path = "/"
	}
	identity := fmt.Sprintf("%q:%x:%s", spec.CacheKey, fingerprint, origin.String())
	key := sha256.Sum256([]byte(identity))

	return filepath.Join(dir, hex.EncodeToString(key[:])+".ref"), nil
}

func (spec RequestSpec) credentialFingerprint(query url.Values, user *url.Userinfo) ([sha256.Size]byte, error) {
	var token [sha256.Size]byte
	if spec.Token != nil {
		err := spec.Token.WithSecret(func(secret string) error {
			token = sha256.Sum256([]byte(secret))

			return nil
		})
		if err != nil {
			return token, fmt.Errorf("%w: unavailable cache credential", ErrConfig)
		}
	}
	var header string
	found := false
	for name, value := range spec.Headers {
		if strings.EqualFold(name, authorizationHeader) {
			if found {
				return token, fmt.Errorf("%w: duplicate authorization header", ErrConfig)
			}
			header, found = value, true
		}
	}
	auth := fmt.Sprintf("%t:%x:%t:%q:%q:%q", spec.BearerAuth, token, found, header, query.Encode(), user.String())

	return sha256.Sum256([]byte(auth)), nil
}

// Hash credentials and signed URL fields separately from dataset selectors.
func credentialParam(key string) bool {
	name := strings.ToLower(key)
	switch name {
	case tokenQueryParam, "apikey", "api_key", "api-key", "key", "password", "passwd", "access_token", "auth",
		"secret", "signature", "sig", "expires", "policy", "key-pair-id", "authorization":
		return true
	default:
		return strings.HasPrefix(name, "x-amz-") || strings.HasPrefix(name, "x-goog-")
	}
}

func blobPath(ref string, digest []byte) string {
	return filepath.Join(filepath.Dir(ref), hex.EncodeToString(digest)+".blob")
}

type cacheMetadata struct {
	Updated    time.Time             `json:"updated"`
	Validators sourcehttp.Validators `json:"validators"`
}

type cacheEntry struct {
	updated    time.Time
	validators sourcehttp.Validators
	digest     [sha256.Size]byte
	checksum   [sha256.Size]byte
}

func (e cacheEntry) parse(ref string, spec RequestSpec, limit int64) (string, error) {
	path := blobPath(ref, e.digest[:])
	if err := parseBlob(path, e.digest[:], limit, spec); err != nil {
		return "", err
	}

	return path, nil
}

func readCache(ref string, spec RequestSpec, limit int64) (string, *cacheEntry, error) {
	entry, err := readCacheEntry(ref)
	if err != nil && !errors.Is(err, errCacheMiss) {
		return "", nil, err
	}
	if entry != nil && time.Since(entry.updated) < spec.CacheTTL {
		path, parseErr := entry.parse(ref, spec, limit)

		return path, nil, parseErr
	}
	if !spec.queryAuthFallback {
		return "", entry, nil
	}
	// Only a fresh query-auth hit can satisfy a Bearer request. Never send
	// its validators or use its stale bytes on a different auth path.
	u, err := queryTokenURL(spec.URLOrPath, tokenQueryParam, spec.Token)
	if err != nil {
		return "", nil, err
	}
	spec.BearerAuth = false
	spec.queryAuthFallback = false
	queryRef, err := requestPath(filepath.Dir(ref), u, spec)
	if err != nil {
		return "", nil, err
	}
	path, _, err := readCache(queryRef, spec, limit)

	return path, entry, err
}

func readCacheEntry(ref string) (*cacheEntry, error) {
	file, err := OpenReadNoFollow(ref)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errCacheMiss
	}
	if err != nil {
		return nil, err
	}
	defer closeQuietly(file)
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: stat cache reference: %w", ErrDownload, err)
	}
	// Allow for JSON escaping of a full-length entity tag.
	const maxRecord = 8192
	if info.Size() < cacheRecordSize || info.Size() > maxRecord || info.ModTime().After(time.Now()) {
		return nil, fmt.Errorf("%w: invalid cache reference", ErrFormat)
	}
	record, err := io.ReadAll(io.LimitReader(file, maxRecord+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read cache reference: %w", ErrDownload, err)
	}
	if int64(len(record)) != info.Size() {
		return nil, fmt.Errorf("%w: cache reference size changed", ErrFormat)
	}
	return decodeReference(ref, record, info.ModTime())
}

func decodeReference(ref string, record []byte, modified time.Time) (*cacheEntry, error) {
	payload := record[:len(record)-sha256.Size]
	if !bytes.Equal(record, cacheRecord(ref, payload)) {
		return nil, fmt.Errorf("%w: cache reference checksum mismatch", ErrFormat)
	}
	entry := &cacheEntry{updated: modified}
	copy(entry.digest[:], payload)
	copy(entry.checksum[:], record[len(payload):])
	if len(record) == cacheRecordSize {
		return entry, nil // Legacy entries have no validators and use the reference mtime.
	}
	var meta cacheMetadata
	if json.Unmarshal(payload[sha256.Size:], &meta) != nil || meta.Updated.IsZero() ||
		meta.Updated.After(time.Now()) || meta.Validators.Validate() != nil {
		return nil, fmt.Errorf("%w: invalid cache metadata", ErrFormat)
	}
	// Touching the reference must never extend a generation's lifetime.
	if meta.Updated.Before(entry.updated) {
		entry.updated = meta.Updated
	}
	entry.validators = meta.Validators

	return entry, nil
}

func encodeReference(ref string, digest []byte, validators sourcehttp.Validators) ([]byte, error) {
	meta, err := json.Marshal(cacheMetadata{Updated: time.Now().UTC(), Validators: validators})
	if err != nil {
		return nil, fmt.Errorf("%w: encode cache metadata: %w", ErrFormat, err)
	}

	return cacheRecord(ref, append(bytes.Clone(digest), meta...)), nil
}

func (f *Fetcher) useCached(
	ctx context.Context, spec RequestSpec, ref string, prior *cacheEntry, validators *sourcehttp.Validators,
) (string, error) {
	lock, err := fsio.AcquireLockWait(ctx, filepath.Join(filepath.Dir(ref), CacheLockName))
	if err != nil {
		return "", fmt.Errorf("%w: lock cache: %w", ErrDownload, err)
	}
	defer closeQuietly(lock)
	current, err := readCacheEntry(ref)
	if err != nil && !errors.Is(err, errCacheMiss) {
		return "", err
	}
	if current == nil || current.checksum != prior.checksum {
		return "", fmt.Errorf("%w: cache generation changed", ErrFormat)
	}
	if validators == nil {
		return f.serveStale(ctx, spec, ref, current)
	}
	path := blobPath(ref, current.digest[:])
	file, err := OpenReadNoFollow(path)
	if err != nil {
		return "", err
	}
	defer closeQuietly(file)
	info, err := verifyBlob(file, current.digest[:], f.effectiveMaxBytes(), spec)
	if err != nil {
		return "", err
	}
	record, err := encodeReference(ref, current.digest[:], *validators)
	if err != nil {
		return "", err
	}
	if err = recheckBlob(file, path, info, current.digest[:]); err != nil {
		return "", err
	}
	if err = ctx.Err(); err != nil {
		return "", fmt.Errorf("%w: revalidation canceled: %w", ErrDownload, err)
	}
	if err = fsio.AtomicWriteMode(ref, record, cacheFileMode); err != nil {
		return "", fmt.Errorf("%w: renew reference: %w", ErrDownload, err)
	}

	return path, nil
}

func recheckBlob(file *os.File, path string, info os.FileInfo, digest []byte) error {
	// Validation may have buffered bytes that have since changed in place.
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("%w: rewind revalidated blob: %w", ErrDownload, err)
	}
	sum, err := snapshotHash(file, info.Size())
	if err != nil {
		return err
	}
	linked, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("%w: inspect revalidated blob: %w", ErrDownload, err)
	}
	if !linked.Mode().IsRegular() || !os.SameFile(info, linked) {
		return fmt.Errorf("%w: cache blob replaced during revalidation", ErrFormat)
	}
	if linked.Size() != info.Size() || !bytes.Equal(sum, digest) {
		return fmt.Errorf("%w: cache blob changed during revalidation", ErrFormat)
	}

	return nil
}

func (f *Fetcher) serveStale(ctx context.Context, spec RequestSpec, ref string, entry *cacheEntry) (string, error) {
	if time.Since(entry.updated) > f.Policy.MaxStaleAge {
		return "", fmt.Errorf("%w: cache exceeds maximum stale age", ErrDownload)
	}
	path, err := entry.parse(ref, spec, f.effectiveMaxBytes())
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("%w: fallback canceled: %w", ErrDownload, err)
	}
	age := time.Since(entry.updated)
	if age < 0 || age > f.Policy.MaxStaleAge {
		return "", fmt.Errorf("%w: invalid fallback age", ErrDownload)
	}
	sourcehttp.Logger(ctx).WarnContext(ctx, "serving stale provider cache",
		slog.String("provider", spec.CacheKey), slog.Duration("age", age))
	if f.Policy.OnStale != nil {
		f.Policy.OnStale(spec.CacheKey)
	}

	return path, nil
}

func parseBlob(path string, digest []byte, limit int64, spec RequestSpec) error {
	file, err := OpenReadNoFollow(path)
	if err != nil {
		return err
	}
	defer closeQuietly(file)
	_, err = verifyBlob(file, digest, limit, spec)

	return err
}

func verifyBlob(file *os.File, digest []byte, limit int64, spec RequestSpec) (os.FileInfo, error) {
	defer fsio.DropPages(file)
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: stat cache blob: %w", ErrDownload, err)
	}
	if info.Size() <= 0 || info.Size() > limit {
		return nil, fmt.Errorf("%w: invalid cache blob size", ErrDownload)
	}
	reader := newBlobReader(io.NewSectionReader(file, 0, info.Size()))
	if err = reader.parse(spec.Validate); err != nil {
		return nil, remoteValidationError(err)
	}
	if spec.pinned != nil && !reader.complete() {
		return nil, fmt.Errorf("%w: incomplete snapshot read", ErrFormat)
	}
	if err = reader.load(info.Size() - 1); err != nil {
		return nil, err
	}
	final, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: restat cache blob: %w", ErrDownload, err)
	}
	if final.Size() != info.Size() || !bytes.Equal(reader.digest.Sum(nil), digest) {
		return nil, fmt.Errorf("%w: cache SHA-256 mismatch", ErrFormat)
	}
	if pin := spec.pinned; pin != nil {
		pin.info, pin.digest, pin.published = info, digest, true
	}

	return info, nil
}

// Hash blocks in file order. ZIP readers can seek backwards, so authenticate
// each reread against the exact block used for the whole-file digest.
const blobBlockSize = 64 << 10

type blobReader struct {
	digest hash.Hash
	err    error
	file   *io.SectionReader
	blocks [][sha256.Size]byte
	size   int64
	offset int64
	mu     sync.Mutex
	buf    [blobBlockSize]byte
}

func newBlobReader(file *io.SectionReader) *blobReader {
	return &blobReader{
		file: file, size: file.Size(), digest: sha256.New(), offset: -1,
		blocks: make([][sha256.Size]byte, 0, 1+(file.Size()-1)/blobBlockSize),
	}
}

func (r *blobReader) parse(validate func(*io.SectionReader) error) error {
	if validate != nil {
		if err := validate(io.NewSectionReader(r, 0, r.size)); err != nil {
			return fmt.Errorf("parse snapshot: %w", err)
		}
	}

	return r.err
}

func (r *blobReader) complete() bool {
	return int64(len(r.blocks))*blobBlockSize >= r.size
}

func (r *blobReader) ReadAt(p []byte, off int64) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if off < 0 {
		return 0, ErrFormat
	}
	if r.err != nil {
		return 0, r.err
	}
	n := 0
	for n < len(p) {
		if off >= r.size {
			return n, io.EOF
		}
		if r.err = r.load(off); r.err != nil {
			return n, r.err
		}
		end := min(blobBlockSize, r.size-r.offset)
		count := copy(p[n:], r.buf[off-r.offset:end])
		n += count
		off += int64(count)
	}

	return n, nil
}

func (r *blobReader) load(off int64) error {
	target := off / blobBlockSize
	for r.offset != target*blobBlockSize {
		index := min(target, int64(len(r.blocks)))
		start := index * blobBlockSize
		block := r.buf[:min(blobBlockSize, r.size-start)]
		if _, err := r.file.ReadAt(block, start); err != nil {
			return fmt.Errorf("%w: read cache block: %w", ErrDownload, err)
		}
		sum := sha256.Sum256(block)
		if index == int64(len(r.blocks)) {
			if _, err := r.digest.Write(block); err != nil {
				return fmt.Errorf("%w: hash cache block: %w", ErrDownload, err)
			}
			r.blocks = append(r.blocks, sum)
		} else if r.blocks[index] != sum {
			return fmt.Errorf("%w: cache block changed", ErrFormat)
		}
		r.offset = start
	}

	return nil
}

// Bind the digest to its request so a misplaced reference fails closed.
func cacheRecord(ref string, payload []byte) []byte {
	checksum := sha256.Sum256(append([]byte(filepath.Base(ref)), payload...))

	return append(bytes.Clone(payload), checksum[:]...)
}

func publishCache(
	ctx context.Context, stage *stagedDownload, ref string, digest []byte, validators sourcehttp.Validators,
) (string, func() error, error) {
	dir, err := openDirectory(filepath.Dir(ref))
	if err != nil {
		return "", nil, fmt.Errorf("%w: open cache directory: %w", ErrDownload, err)
	}
	closeQuietly(dir)
	lockPath := filepath.Join(filepath.Dir(ref), CacheLockName)
	lock, err := fsio.AcquireLockWait(ctx, lockPath)
	if err != nil {
		return "", nil, fmt.Errorf("%w: lock cache directory: %w", ErrDownload, err)
	}
	defer closeQuietly(lock)
	record, err := encodeReference(ref, digest, validators)
	if err != nil {
		return "", nil, err
	}
	root, name, err := fsio.OpenParent(ref)
	if err != nil {
		return "", nil, fmt.Errorf("%w: pin cache directory: %w", ErrDownload, err)
	}
	pin := &pinnedFile{path: blobPath(ref, digest), info: stage.info, digest: digest, remote: true}
	err = publishReference(ctx, root, stage, name, record, pin)
	if err = errors.Join(err, root.Close()); err != nil {
		return "", nil, err
	}

	return pin.path, keepSource, nil
}

func publishReference(
	ctx context.Context, root *os.Root, stage *stagedDownload, name string, record []byte, pin *pinnedFile,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: publish canceled: %w", ErrDownload, err)
	}
	if err := fsio.CheckStagedDir(root, stage.root); err != nil {
		return fmt.Errorf("%w: check download directory: %w", ErrFormat, err)
	}
	tmp := filepath.Base(stage.file.Name())
	if err := fsio.CheckStaged(stage.root, tmp, stage.info); err != nil {
		return fmt.Errorf("%w: check download: %w", ErrFormat, err)
	}
	blob := filepath.Base(pin.path)
	linkErr := root.Link(filepath.Join(filepath.Base(stage.root.Name()), tmp), blob)
	if linkErr != nil && !errors.Is(linkErr, os.ErrExist) {
		return fmt.Errorf("%w: publish cache blob: %w", ErrDownload, linkErr)
	}
	// Only a pre-existing shared blob may differ from the staged inode.
	pin.published = linkErr == nil
	err := pin.check(false)
	if err == nil {
		if replaceErr := replaceReference(ctx, root, stage, name, record, pin); replaceErr != nil {
			err = fmt.Errorf("%w: publish cache reference: %w", ErrDownload, replaceErr)
		}
	}
	if err != nil && linkErr == nil {
		return errors.Join(err, fsio.RemoveStaged(root, blob, stage.info))
	}

	return err
}

func replaceReference(
	ctx context.Context, root *os.Root, stage *stagedDownload, name string, record []byte, pin *pinnedFile,
) error {
	tmp := ".ref-" + rand.Text()
	index, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, cacheFileMode)
	if err != nil {
		return fmt.Errorf("stage cache reference: %w", err)
	}
	info, err := index.Stat()
	if err != nil {
		return errors.Join(fmt.Errorf("pin cache reference: %w", err), index.Close())
	}
	if _, err = index.Write(record); err == nil {
		err = syncStaged(index)
	}
	if err = errors.Join(err, index.Close(), stage.cleanup(), ctx.Err()); err == nil {
		_, err = fsio.PinnedParent(root, root.Name())
	}
	if err == nil {
		err = fsio.CheckStaged(root, tmp, info)
	}
	if err == nil {
		err = fsio.CheckStaged(root, filepath.Base(pin.path), pin.info)
	}
	if err == nil {
		err = root.Rename(tmp, name)
	}
	if err != nil {
		return errors.Join(err, fsio.RemoveStaged(root, tmp, info))
	}

	return nil
}

// Never retain an error chain containing reflected credentials.
func remoteValidationError(err error) error {
	if errors.Is(err, ErrDownload) {
		return fmt.Errorf("%w: remote validation failed", ErrDownload)
	}

	return fmt.Errorf("%w: remote validation failed", ErrFormat)
}

type streamOpener func(*io.SectionReader) (io.Reader, func(), error)

func fetchStream(
	ctx context.Context,
	fetcher *Fetcher,
	spec RequestSpec,
	open streamOpener,
	parse func(io.Reader) error,
) error {
	spec.Validate = func(file *io.SectionReader) error {
		r, closeStream, err := open(file)
		if err != nil {
			return err
		}
		defer closeStream()

		return parse(r)
	}
	return fetcher.Parse(ctx, spec)
}

// Parse validates the artifact and pins it for replay when two passes are requested.
func (f *Fetcher) Parse(ctx context.Context, spec RequestSpec) error {
	if spec.Validate == nil {
		return fmt.Errorf("%w: missing artifact parser", ErrConfig)
	}
	if f.Passes != nil {
		return f.pin(ctx, spec)
	}
	_, cleanup, err := f.Open(ctx, spec)
	if err != nil {
		return err
	}

	return cleanup()
}

func fetchParsed[T any](
	ctx context.Context,
	fetcher *Fetcher,
	spec RequestSpec,
	open streamOpener,
	parse func(io.Reader) (*T, error),
) (*T, error) {
	var data *T
	// The pinned parser runs again, but only the first pass returns a result.
	dst := &data
	err := fetchStream(ctx, fetcher, spec, open, func(r io.Reader) error {
		parsed, parseErr := parse(r)
		if dst != nil {
			*dst = parsed
		}

		return parseErr
	})
	dst = nil
	if err != nil {
		return nil, err
	}

	return data, nil
}

package providers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/fsio"
)

const (
	cacheRecordSize = 2 * sha256.Size
	// CacheLockName serializes publication and rollback of blobs shared by request keys.
	CacheLockName = ".georoute-cache.lock"
)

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

func readCache(ref string, spec RequestSpec, limit int64) (string, error) {
	path, err := readCacheEntry(ref, spec, limit)
	if err != nil || path != "" || !spec.queryAuthFallback {
		return path, err
	}
	u, err := queryTokenURL(spec.URLOrPath, tokenQueryParam, spec.Token)
	if err != nil {
		return "", err
	}
	spec.BearerAuth = false
	queryRef, err := requestPath(filepath.Dir(ref), u, spec)
	if err != nil {
		return "", err
	}

	return readCacheEntry(queryRef, spec, limit)
}

func readCacheEntry(ref string, spec RequestSpec, limit int64) (string, error) {
	file, err := OpenReadNoFollow(ref)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer closeQuietly(file)
	info, err := file.Stat()
	if err != nil {
		return "", fmt.Errorf("%w: stat cache reference: %w", ErrDownload, err)
	}
	var record [cacheRecordSize]byte
	if !info.Mode().IsRegular() || info.Size() != int64(len(record)) {
		return "", fmt.Errorf("%w: invalid cache reference", ErrFormat)
	}
	age := time.Since(info.ModTime())
	if age < 0 {
		return "", fmt.Errorf("%w: future cache timestamp", ErrFormat)
	}
	if age >= spec.CacheTTL {
		return "", nil
	}
	if _, err := io.ReadFull(file, record[:]); err != nil {
		return "", fmt.Errorf("%w: read cache reference: %w", ErrDownload, err)
	}
	digest := record[:sha256.Size]
	if !bytes.Equal(record[:], cacheRecord(ref, digest)) {
		return "", fmt.Errorf("%w: cache reference checksum mismatch", ErrFormat)
	}
	path := blobPath(ref, digest)
	if err := parseBlob(path, digest, limit, spec); err != nil {
		return "", err
	}

	return path, nil
}

func parseBlob(path string, digest []byte, limit int64, spec RequestSpec) error {
	file, err := OpenReadNoFollow(path)
	if err != nil {
		return err
	}
	defer closeQuietly(file)
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("%w: stat cache blob: %w", ErrDownload, err)
	}
	if info.Size() <= 0 || info.Size() > limit {
		return fmt.Errorf("%w: invalid cache blob size", ErrDownload)
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, limit+1))
	if err != nil {
		return fmt.Errorf("%w: hash cache blob: %w", ErrDownload, err)
	}
	if n != info.Size() || !bytes.Equal(hash.Sum(nil), digest) {
		return fmt.Errorf("%w: cache SHA-256 mismatch", ErrFormat)
	}

	return spec.validateRemote(io.NewSectionReader(file, 0, n))
}

// Bind the digest to its request so a misplaced reference fails closed.
func cacheRecord(ref string, digest []byte) []byte {
	checksum := sha256.Sum256(append([]byte(filepath.Base(ref)), digest...))

	return append(bytes.Clone(digest), checksum[:]...)
}

func publishCache(ctx context.Context, tmp, ref string, digest []byte) (string, func(), error) {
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
	if cancelErr := ctx.Err(); cancelErr != nil {
		return "", nil, fmt.Errorf("%w: publish canceled: %w", ErrDownload, cancelErr)
	}

	index, err := os.CreateTemp(filepath.Dir(tmp), ".ref-*")
	if err != nil {
		return "", nil, fmt.Errorf("%w: stage cache reference: %w", ErrDownload, err)
	}
	indexPath := index.Name()
	if _, err = index.Write(cacheRecord(ref, digest)); err != nil {
		return "", nil, errors.Join(fmt.Errorf("%w: write cache reference: %w", ErrDownload, err),
			index.Close(), fsio.RemoveTemp(os.Remove, indexPath))
	}
	if err = syncAndClose(index); err != nil {
		return "", nil, errors.Join(err, fsio.RemoveTemp(os.Remove, indexPath))
	}
	path, done, err := publishReference(ctx, tmp, indexPath, ref, digest)
	if err != nil {
		return "", nil, errors.Join(err, fsio.RemoveTemp(os.Remove, indexPath))
	}

	return path, done, nil
}

func publishReference(ctx context.Context, tmp, indexPath, ref string, digest []byte) (string, func(), error) {
	if err := ctx.Err(); err != nil {
		return "", nil, fmt.Errorf("%w: publish canceled: %w", ErrDownload, err)
	}
	path := blobPath(ref, digest)
	linkErr := os.Link(tmp, path)
	if errors.Is(linkErr, os.ErrExist) {
		info, statErr := os.Stat(tmp)
		if statErr != nil {
			return "", nil, fmt.Errorf("%w: stat staged blob: %w", ErrDownload, statErr)
		}
		if err := parseBlob(path, digest, info.Size(), RequestSpec{}); err != nil {
			return "", nil, err
		}
	} else if linkErr != nil {
		return "", nil, fmt.Errorf("%w: publish cache blob: %w", ErrDownload, linkErr)
	}
	err := ctx.Err()
	if err == nil {
		err = os.Rename(indexPath, ref)
	}
	if err != nil {
		if linkErr == nil {
			err = errors.Join(err, fsio.RemoveTemp(os.Remove, path))
		}

		return "", nil, fmt.Errorf("%w: publish cache reference: %w", ErrDownload, err)
	}

	return path, func() {}, nil
}

func (spec RequestSpec) validateRemote(r *io.SectionReader) error {
	if spec.Validate == nil {
		return nil
	}
	if err := spec.Validate(r); err != nil {
		// Never retain an error chain containing reflected credentials.
		if errors.Is(err, ErrDownload) {
			return fmt.Errorf("%w: remote validation failed", ErrDownload)
		}

		return fmt.Errorf("%w: remote validation failed", ErrFormat)
	}

	return nil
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
	_, cleanup, err := fetcher.Open(ctx, spec)
	if err != nil {
		return err
	}
	cleanup()

	return nil
}

func fetchParsed[T any](
	ctx context.Context,
	fetcher *Fetcher,
	spec RequestSpec,
	open streamOpener,
	parse func(io.Reader) (*T, error),
) (*T, error) {
	var data *T
	err := fetchStream(ctx, fetcher, spec, open, func(r io.Reader) error {
		var parseErr error
		data, parseErr = parse(r)

		return parseErr
	})
	if err != nil {
		return nil, err
	}

	return data, nil
}

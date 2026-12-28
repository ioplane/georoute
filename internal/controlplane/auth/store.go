package auth

import (
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ioplane/georoute/internal/fsio"
)

const (
	privateMode   = 0o700
	stateName     = "state.json"
	maxStateBytes = 128 << 20
	secretDir     = "secrets"
)

type snapshot struct {
	Keys      map[string]KeyRecord   `json:"keys"`
	Nonces    map[string]nonceRecord `json:"nonces"`
	Mutations map[string]mutation    `json:"mutations"`
	Pending   *auditCommit           `json:"pending,omitempty"`
}

// StoreOptions configures the offline input directory and registry callbacks.
type StoreOptions struct {
	Clock        func() time.Time
	OnKeyRevoked func(string)
	SecretsDir   string
}

// Store serializes verification, durable writes and secret disposal.
type Store struct {
	options StoreOptions
	state   snapshot
	lock    *os.File
	audit   *os.File
	secrets map[string]*SecretKey
	dir     string
	mu      sync.Mutex
	failed  bool
}

func private(info os.FileInfo, mode os.FileMode) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)

	return ok && int(stat.Uid) == os.Geteuid() && info.Mode() == mode
}

func ensureDir(path string) error {
	if err := os.Mkdir(path, privateMode); err != nil && !errors.Is(err, os.ErrExist) {
		return failure(ReasonUnavailable)
	}
	info, err := os.Lstat(path)
	if err != nil || !private(info, os.ModeDir|privateMode) {
		return failure(ReasonUnavailable)
	}

	return nil
}

func openPrivate(path string, flags int) (*os.File, error) {
	f, err := os.OpenFile(path, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK, fsio.SecretFileMode)
	if err != nil {
		return nil, failure(ReasonUnavailable)
	}
	info, err := f.Stat()
	if err != nil || !private(info, fsio.SecretFileMode) {
		fsio.CloseQuietly(f)

		return nil, failure(ReasonUnavailable)
	}

	return f, nil
}

func readPrivate(path string, limit int64) ([]byte, error) {
	f, err := openPrivate(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer fsio.CloseQuietly(f)
	info, err := f.Stat()
	if err != nil || info.Size() > limit {
		return nil, failure(ReasonUnavailable)
	}
	raw := make([]byte, info.Size()+1)
	n, err := io.ReadFull(f, raw)
	if int64(n) != info.Size() || !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		clear(raw)

		return nil, failure(ReasonUnavailable)
	}

	return raw[:n], nil
}

// OpenStore holds an exclusive nonblocking lock until Close.
func OpenStore(dir string, opts StoreOptions) (*Store, error) {
	if dir == "" || ensureDir(dir) != nil {
		return nil, failure(ReasonUnavailable)
	}
	lock, err := openPrivate(filepath.Join(dir, ".control-plane.lock"), os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		fsio.CloseQuietly(lock)

		return nil, failure(ReasonUnavailable)
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	s := &Store{dir: dir, options: opts, lock: lock, secrets: make(map[string]*SecretKey)}
	if err = s.restore(); err != nil {
		return nil, errors.Join(err, s.Close())
	}

	return s, nil
}

func (s *Store) restore() error {
	if err := ensureDir(filepath.Join(s.dir, secretDir)); err != nil {
		return err
	}
	path := filepath.Join(s.dir, stateName)
	_, err := os.Lstat(path)
	fresh := errors.Is(err, os.ErrNotExist)
	flags := os.O_RDWR | os.O_APPEND
	if fresh {
		flags |= os.O_CREATE
	}
	s.audit, err = openPrivate(filepath.Join(s.dir, "audit.ndjson"), flags)
	if err != nil {
		return err
	}
	if fresh {
		info, statErr := s.audit.Stat()
		if statErr != nil || info.Size() != 0 {
			return failure(ReasonUnavailable)
		}
		s.state = snapshot{
			Keys: make(map[string]KeyRecord), Nonces: make(map[string]nonceRecord),
			Mutations: make(map[string]mutation),
		}

		return s.save()
	}

	if err = s.loadSnapshot(path); err != nil {
		return err
	}

	return s.scanAudit(func(AuditRecord) {})
}

func (s *Store) loadSnapshot(path string) error {
	raw, err := readPrivate(path, maxStateBytes)
	if err != nil || json.Unmarshal(raw, &s.state, json.RejectUnknownMembers(true)) != nil ||
		s.state.Keys == nil || s.state.Nonces == nil || s.state.Mutations == nil {
		return failure(ReasonUnavailable)
	}
	if s.restoreKeys() != nil || !s.validNonces() || !s.restoreMutations() {
		return failure(ReasonUnavailable)
	}
	if err = s.finishAudit(); err != nil {
		return err
	}

	return s.save()
}

// A failed rename or sync can leave the commit point uncertain. Require reopen.
func (s *Store) unavailable() error {
	s.failed = true

	return failure(ReasonUnavailable)
}

func (s *Store) save() error {
	raw, err := json.Marshal(s.state)
	if err != nil || len(raw) > maxStateBytes ||
		fsio.AtomicWriteMode(filepath.Join(s.dir, stateName), raw, fsio.SecretFileMode) != nil {
		return s.unavailable()
	}

	return nil
}

// Close clears all loaded keys and releases the flock by closing its descriptor.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.failed = true
	for _, key := range s.secrets {
		key.Zero()
	}
	clear(s.secrets)
	var err error
	if s.audit != nil {
		err = s.audit.Close()
		s.audit = nil
	}
	if s.lock != nil {
		err = errors.Join(err, s.lock.Close())
		s.lock = nil
	}
	if err != nil {
		return failure(ReasonUnavailable)
	}

	return nil
}

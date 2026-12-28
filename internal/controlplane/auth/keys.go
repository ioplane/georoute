package auth

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"

	"github.com/ioplane/georoute/internal/fsio"
)

// KeyRequest describes a remote enrollment without any symmetric material.
type KeyRequest struct {
	Subject    string
	Role       Role
	AuthScheme AuthScheme
	PublicKey  string
}

func (k KeyRecord) fingerprint() (string, error) {
	if !validPrincipal(k.Principal) || !k.Role.Valid() {
		return "", failure(ReasonInvalidArgument)
	}
	switch k.AuthScheme {
	case AuthSchemeEd25519:
		pub, err := ParseEd25519PublicKey(k.PublicKey)
		if err != nil {
			return "", err
		}

		return BodyDigestHex(pub), nil
	case AuthSchemeHKDFHMACSHA256:
		if k.PublicKey != "" || k.Role.IsAutomationForbidden() {
			return "", failure(ReasonInvalidArgument)
		}

		return "", nil
	default:
		return "", failure(ReasonInvalidArgument)
	}
}

func (k KeyRecord) live() bool {
	return k.State == KeyStateActive || k.State == KeyStatePending
}

func (k KeyRecord) validState() bool {
	if !validUUID(k.RequestID) || k.CreatedAt.IsZero() ||
		(!validPrincipal(k.RequestedBy) && k.RequestedBy != ReservedLocalActor) {
		return false
	}
	switch k.State {
	case KeyStatePending, KeyStateExpired:
		return k.KeyID == "" && k.ExpiresAt.Equal(k.CreatedAt.Add(KeyRequestTTL)) &&
			k.RevokedAt.IsZero() && k.ApprovedBy == ""
	case KeyStateActive, KeyStateRevoked:
		return validKeyID(k.KeyID) && (k.State == KeyStateActive) == k.RevokedAt.IsZero() &&
			(k.ApprovedBy == ReservedLocalActor || validPrincipal(k.ApprovedBy) && k.ApprovedBy != k.RequestedBy)
	default:
		return false
	}
}

func (s *Store) restoreKeys() error {
	for id, k := range s.state.Keys {
		if id != k.RequestID || !k.validState() {
			return failure(ReasonUnavailable)
		}
	}
	s.expire(s.options.Clock())
	if err := validateKeys(s.state.Keys); err != nil {
		return err
	}
	for _, k := range s.state.Keys {
		if k.AuthScheme == AuthSchemeHKDFHMACSHA256 && k.State == KeyStateActive {
			secret, err := LoadSecretKeyFile(s.secretPath(k.KeyID))
			if err != nil {
				return err
			}
			s.secrets[k.KeyID] = secret
		}
	}
	return nil
}

func validateKeys(keys map[string]KeyRecord) error {
	roles := make(map[string]Role)
	ids := make(map[string]bool)
	public := make(map[string]bool)
	count := 0
	for _, k := range keys {
		fp, err := k.fingerprint()
		if err != nil {
			return err
		}
		if ids[k.KeyID] || public[fp] {
			return failure(ReasonAlreadyExists)
		}
		ids[k.KeyID], public[fp] = k.KeyID != "", fp != ""
		if !k.live() {
			continue
		}
		if role, ok := roles[k.Principal]; ok && role != k.Role {
			return failure(ReasonAlreadyExists)
		}
		roles[k.Principal] = k.Role
		count++
	}
	if count > MaxActiveAndPendingKeys {
		return failure(ReasonResourceExhausted)
	}

	return nil
}

func (s *Store) expire(now time.Time) {
	for id, key := range s.state.Keys {
		if key.State == KeyStatePending && !now.Before(key.ExpiresAt) {
			key.State = KeyStateExpired
			s.state.Keys[id] = key
		}
	}
}

func (s *Store) active(id string) (KeyRecord, bool) {
	for _, key := range s.state.Keys {
		if key.KeyID == id && key.State == KeyStateActive {
			return key, true
		}
	}

	return KeyRecord{}, false
}

// RequestKey creates a pending request after transport authorization.
func (s *Store) RequestKey(requester string, req KeyRequest) (KeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return KeyRecord{}, failure(ReasonUnavailable)
	}
	if !validPrincipal(requester) {
		return KeyRecord{}, failure(ReasonInvalidArgument)
	}
	now := s.options.Clock().UTC()
	s.expire(now)
	key := KeyRecord{
		RequestID: uuid.NewString(), Principal: req.Subject, Role: req.Role, AuthScheme: req.AuthScheme,
		PublicKey: req.PublicKey, State: KeyStatePending, RequestedBy: requester,
		CreatedAt: now, ExpiresAt: now.Add(KeyRequestTTL),
	}
	s.state.Keys[key.RequestID] = key
	if err := validateKeys(s.state.Keys); err != nil {
		delete(s.state.Keys, key.RequestID)

		return KeyRecord{}, err
	}

	return s.commitKey(key)
}

func (s *Store) commitKey(key KeyRecord) (KeyRecord, error) {
	s.state.Keys[key.RequestID] = key
	if err := s.save(); err != nil {
		return KeyRecord{}, err
	}

	return key, nil
}

// GetKeyRequest returns the current lifecycle state.
func (s *Store) GetKeyRequest(id string) (KeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return KeyRecord{}, failure(ReasonUnavailable)
	}
	s.expire(s.options.Clock())
	key, ok := s.state.Keys[id]
	if !ok {
		return KeyRecord{}, failure(ReasonNotFound)
	}

	return key, nil
}

// ApproveKey checks the stored requester independently of the transport.
func (s *Store) ApproveKey(id, approver string) (KeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return KeyRecord{}, failure(ReasonUnavailable)
	}
	s.expire(s.options.Clock())
	key, ok := s.state.Keys[id]
	switch {
	case !ok:
		return KeyRecord{}, failure(ReasonNotFound)
	case !validPrincipal(approver):
		return KeyRecord{}, failure(ReasonPermissionDenied)
	case approver == key.RequestedBy:
		return KeyRecord{}, failure(ReasonSoDSamePrincipal)
	case key.State == KeyStateExpired:
		return KeyRecord{}, failure(ReasonRequestExpired)
	case key.State != KeyStatePending:
		return KeyRecord{}, failure(ReasonRequestNotPending)
	}
	key.ExpiresAt = time.Time{}
	key.State, key.ApprovedBy, key.KeyID = KeyStateActive, approver, uuid.NewString()
	if key.AuthScheme == AuthSchemeHKDFHMACSHA256 {
		if err := s.installSecret(key); err != nil {
			return KeyRecord{}, err
		}
	}

	return s.commitKey(key)
}

func (s *Store) secretPath(id string) string {
	return filepath.Join(s.dir, secretDir, id+".key")
}

func (s *Store) installSecret(key KeyRecord) error {
	if s.options.SecretsDir == "" {
		return failure(ReasonKeyMaterialUnavailable)
	}
	secret, err := LoadSecretKeyFile(filepath.Join(s.options.SecretsDir, key.RequestID+".key"))
	if err != nil {
		return err
	}
	raw := hex.AppendEncode(nil, secret.secret)
	defer clear(raw)
	if err = fsio.AtomicWriteMode(s.secretPath(key.KeyID), raw, fsio.SecretFileMode); err != nil {
		secret.Zero()

		return failure(ReasonKeyMaterialUnavailable)
	}
	s.secrets[key.KeyID] = secret

	return nil
}

// OnRevoke adds a stream owner to the store's revocation callback.
func (s *Store) OnRevoke(fn func(string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prior := s.options.OnKeyRevoked
	s.options.OnKeyRevoked = func(id string) {
		if prior != nil {
			prior(id)
		}
		fn(id)
	}
}

// RevokeKey releases the mutex before notifying stream owners.
func (s *Store) RevokeKey(id string) error {
	s.mu.Lock()
	err := s.revoke(id)
	notify := s.options.OnKeyRevoked
	s.mu.Unlock()
	if err == nil && notify != nil {
		notify(id)
	}

	return err
}

func (s *Store) revoke(id string) error {
	if s.failed {
		return failure(ReasonUnavailable)
	}
	key, ok := s.active(id)
	if !ok {
		return failure(ReasonNotFound)
	}
	key.ExpiresAt = time.Time{}
	key.State, key.RevokedAt = KeyStateRevoked, s.options.Clock().UTC()
	if _, err := s.commitKey(key); err != nil {
		return err
	}
	if secret := s.secrets[id]; secret != nil {
		secret.Zero()
		delete(s.secrets, id)
		if err := os.Remove(s.secretPath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return s.unavailable()
		}
	}

	return nil
}

// KeyByID reads public key metadata including revocation time.
func (s *Store) KeyByID(id string) (KeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return KeyRecord{}, failure(ReasonUnavailable)
	}
	for _, k := range s.state.Keys {
		if id != "" && k.KeyID == id {
			return k, nil
		}
	}
	return KeyRecord{}, failure(ReasonNotFound)
}

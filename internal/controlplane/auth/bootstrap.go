package auth

import (
	"encoding/json/v2"
	"maps"

	"github.com/google/uuid"
)

const (
	importKeys  Operation = "bootstrap.import_keys"
	recoverKeys Operation = "bootstrap.recover_keys"
	minAdmins             = 2
)

// BootstrapKeys ignores the host file once two administrators are active.
func (s *Store) BootstrapKeys(bootstrapPath string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return false, failure(ReasonUnavailable)
	}
	admins := make(map[string]bool)
	for _, k := range s.state.Keys {
		if k.Role == RoleKeyAdmin && k.State == KeyStateActive {
			admins[k.Principal] = true
		}
	}
	if len(admins) >= minAdmins {
		return false, nil
	}
	err := s.importAdmins(bootstrapPath, importKeys)

	return err == nil, err
}

// RecoverAdminKeys replaces the administrative trust anchors under the store lock.
func (s *Store) RecoverAdminKeys(recoveryPath string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return failure(ReasonUnavailable)
	}

	return s.importAdmins(recoveryPath, recoverKeys)
}

func (s *Store) importAdmins(path string, op Operation) error {
	rec := AuditRecord{
		Actor: ReservedLocalActor, WireProtocol: WireProtocolLocal, Operation: op,
		Action: string(op), Outcome: AuditDenied, RecordedAt: s.options.Clock().UTC(),
		RecordID: uuid.NewString(), RequestID: uuid.NewString(),
	}
	keys, err := s.adminCandidate(path, rec)
	if err != nil {
		if logErr := s.appendAudit(rec); logErr != nil {
			return logErr
		}

		return err
	}
	info, err := s.audit.Stat()
	if err != nil {
		return s.unavailable()
	}
	// Commit the registry and audit intent together. Replay only the missing suffix on restart.
	rec.Outcome = AuditAllowed
	s.state.Keys = keys
	s.state.Pending = &auditCommit{Offset: info.Size(), Record: rec}
	if err = s.save(); err != nil {
		return err
	}
	if err = s.finishAudit(); err != nil {
		return err
	}

	return s.save()
}

func (s *Store) adminCandidate(path string, rec AuditRecord) (map[string]KeyRecord, error) {
	raw, err := readPrivate(path, MaxKeyFileBytes)
	var file BootstrapFile
	if err != nil || json.Unmarshal(raw, &file, json.RejectUnknownMembers(true)) != nil ||
		len(file.Keys) < minAdmins || rec.Operation == importKeys && len(file.Keys) != minAdmins {
		return nil, failure(ReasonInvalidArgument)
	}
	keys := s.replacementBase(rec)
	admins := make(map[string]bool)
	for _, entry := range file.Keys {
		if entry.Role != RoleKeyAdmin || entry.AuthScheme != AuthSchemeEd25519 || !validKeyID(entry.KeyID) {
			return nil, failure(ReasonInvalidArgument)
		}
		id := uuid.NewString()
		admins[entry.Principal] = true
		keys[id] = KeyRecord{
			KeyID: entry.KeyID, RequestID: id, Principal: entry.Principal, Role: entry.Role,
			AuthScheme: entry.AuthScheme, PublicKey: entry.PublicKey, State: KeyStateActive,
			CreatedAt: rec.RecordedAt, RequestedBy: ReservedLocalActor, ApprovedBy: ReservedLocalActor,
		}
	}
	if len(admins) < minAdmins {
		return nil, failure(ReasonInvalidArgument)
	}
	if err = validateKeys(keys); err != nil {
		return nil, err
	}

	return keys, nil
}

func (s *Store) replacementBase(rec AuditRecord) map[string]KeyRecord {
	keys := maps.Clone(s.state.Keys)
	for id, key := range keys {
		switch {
		case rec.Operation == recoverKeys && key.Role == RoleKeyAdmin && key.State == KeyStateActive:
			key.State, key.RevokedAt = KeyStateRevoked, rec.RecordedAt
		case key.State == KeyStatePending && (!rec.RecordedAt.Before(key.ExpiresAt) ||
			rec.Operation == recoverKeys && key.Role == RoleKeyAdmin):
			key.State = KeyStateExpired
		}
		keys[id] = key
	}

	return keys
}

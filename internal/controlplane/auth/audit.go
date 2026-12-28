package auth

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

type auditCommit struct {
	Record AuditRecord `json:"record"`
	Offset int64       `json:"offset"`
}

func (s *Store) finishAudit() error {
	p := s.state.Pending
	if p == nil {
		return nil
	}
	if p.Offset < 0 || !p.Record.valid() || p.Record.Outcome != AuditAllowed {
		return s.unavailable()
	}
	line, err := json.Marshal(p.Record)
	if err != nil {
		return s.unavailable()
	}
	line = append(line, '\n')
	info, err := s.audit.Stat()
	if err != nil || info.Size() < p.Offset || info.Size()-p.Offset > int64(len(line)) {
		return s.unavailable()
	}
	prefix := make([]byte, info.Size()-p.Offset)
	if _, err = s.audit.ReadAt(prefix, p.Offset); err != nil || !bytes.HasPrefix(line, prefix) {
		return s.unavailable()
	}
	if err = s.writeAudit(line[len(prefix):]); err != nil {
		return err
	}
	s.state.Pending = nil

	return nil
}

func (s *Store) writeAudit(line []byte) error {
	if _, err := s.audit.Write(line); err != nil || s.audit.Sync() != nil {
		return s.unavailable()
	}

	return nil
}

func validText(v string) bool {
	const maxText = 256

	return utf8.ValidString(v) && utf8.RuneCountInString(v) <= maxText && strings.IndexFunc(v, unicode.IsControl) < 0
}

func (r AuditRecord) valid() bool {
	if r.ErrorReason != "" && !r.ErrorReason.valid() {
		return false
	}
	if !validUUID(r.RecordID) || !validUUID(r.RequestID) || r.RecordedAt.IsZero() ||
		!validText(r.Reason) || !validText(r.Resource) {
		return false
	}
	if r.WireProtocol == WireProtocolLocal {
		return r.Actor == ReservedLocalActor && r.KeyID == "" && r.Action == string(r.Operation) &&
			(r.Operation == importKeys || r.Operation == recoverKeys) &&
			(r.Outcome == AuditAllowed || r.Outcome == AuditDenied)
	}

	return r.validRemote()
}

func (r AuditRecord) validRemote() bool {
	p, ok := PolicyFor(r.Operation)
	if !ok || !r.WireProtocol.IsRemote() || !validPrincipal(r.Actor) || !validKeyID(r.KeyID) || r.Action != p.Action {
		return false
	}

	return r.Outcome == AuditDenied ||
		p.Mutation() && (r.Outcome == AuditStarted || r.Outcome == AuditSucceeded || r.Outcome == AuditFailed)
}

// redactText masks master keys and both signature encodings in operator text.
func redactText(v string) string {
	run := 0
	for i := range len(v) {
		c := v[i]
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' {
			run++
			if run == hex.EncodedLen(sha256.Size) {
				return "[redacted]"
			}
		} else {
			run = 0
		}
	}

	return v
}

// AppendAudit persists a typed event without request bodies or headers.
func (s *Store) AppendAudit(rec AuditRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return failure(ReasonUnavailable)
	}

	return s.appendAudit(rec)
}

func (s *Store) appendAudit(rec AuditRecord) error {
	if rec.RecordID == "" {
		rec.RecordID = uuid.NewString()
	}
	if rec.RequestID == "" {
		rec.RequestID = uuid.NewString()
	}
	if rec.RecordedAt.IsZero() {
		rec.RecordedAt = s.options.Clock().UTC()
	}
	if !rec.valid() {
		return failure(ReasonInvalidArgument)
	}
	rec.Reason = redactText(rec.Reason)
	rec.Resource = redactText(rec.Resource)
	line, err := json.Marshal(rec)
	if err != nil {
		return failure(ReasonInvalidArgument)
	}

	return s.writeAudit(append(line, '\n'))
}

// AuditQuery selects a half-open time interval and optional exact filters.
type AuditQuery struct {
	Since  time.Time
	Until  time.Time
	Actor  string
	Action string
	Cursor string
	Limit  int
}

// AuditPage is a bounded segment of the log.
type AuditPage struct {
	NextCursor string
	Items      []AuditRecord
}

func (q AuditQuery) matches(r AuditRecord) bool {
	return (q.Actor == "" || r.Actor == q.Actor) && (q.Action == "" || r.Action == q.Action) &&
		(q.Since.IsZero() || !r.RecordedAt.Before(q.Since)) && (q.Until.IsZero() || r.RecordedAt.Before(q.Until))
}

func (s *Store) scanAudit(visit func(AuditRecord)) error {
	info, err := s.audit.Stat()
	if err != nil {
		return s.unavailable()
	}
	reader := bufio.NewReaderSize(io.NewSectionReader(s.audit, 0, info.Size()), MaxHeaderBlockBytes)
	for {
		line, readErr := reader.ReadSlice('\n')
		if errors.Is(readErr, io.EOF) && len(line) == 0 {
			return nil
		}
		var rec AuditRecord
		if readErr != nil || json.Unmarshal(line, &rec, json.RejectUnknownMembers(true)) != nil || !rec.valid() {
			return s.unavailable()
		}
		visit(rec)
	}
}

// ListAuditRecords reads a consistent log prefix with bounded page memory.
func (s *Store) ListAuditRecords(q AuditQuery) (AuditPage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return AuditPage{}, failure(ReasonUnavailable)
	}
	filter := []string{
		"audit", q.Actor, q.Action, q.Since.UTC().Format(time.RFC3339Nano), q.Until.UTC().Format(time.RFC3339Nano),
	}
	page, err := newPage[AuditRecord](q.Cursor, q.Limit, DefaultAuditLimit, MaxAuditLimit, filter)
	if err != nil {
		return AuditPage{}, err
	}
	err = s.scanAudit(func(rec AuditRecord) {
		if q.matches(rec) {
			page.add(rec, rec.RecordedAt, rec.RecordID)
		}
	})
	if err != nil {
		return AuditPage{}, err
	}
	items, next, err := page.result()

	return AuditPage{Items: items, NextCursor: next}, err
}

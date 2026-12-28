package auth

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func instant() time.Time {
	return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
}

func openTest(t *testing.T, dir string, opts StoreOptions) *Store {
	t.Helper()
	check(t, os.MkdirAll(dir, 0o700))
	check(t, os.Chmod(dir, 0o700))
	if opts.Clock == nil {
		opts.Clock = instant
	}
	s, err := OpenStore(dir, opts)
	check(t, err)
	t.Cleanup(func() { check(t, s.Close()) })

	return s
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	check(t, os.WriteFile(path, data, 0o600))
}

func admins(t *testing.T, prefix string) (BootstrapFile, ed25519.PrivateKey) {
	t.Helper()
	first, priv := keyPair(t)
	second, _ := keyPair(t)

	return BootstrapFile{Keys: []BootstrapKeyEntry{
		{prefix + "1", "alice", RoleKeyAdmin, AuthSchemeEd25519, first},
		{prefix + "2", "bob", RoleKeyAdmin, AuthSchemeEd25519, second},
	}}, priv
}

func writeAdmins(t *testing.T, path string, file BootstrapFile) {
	t.Helper()
	raw, err := json.Marshal(file)
	check(t, err)
	writeFile(t, path, raw)
}

func bootstrap(t *testing.T, s *Store) ed25519.PrivateKey {
	t.Helper()
	file, priv := admins(t, "key")
	path := filepath.Join(t.TempDir(), "admins.json")
	writeAdmins(t, path, file)
	ok, err := s.BootstrapKeys(path)
	check(t, err)
	if !ok {
		t.Fatal("bootstrap skipped")
	}
	ok, err = s.BootstrapKeys("absent")
	check(t, err)
	if ok {
		t.Fatal("repeated bootstrap")
	}

	return priv
}

func TestStoreSafety(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "registry")
	s := openTest(t, dir, StoreOptions{})
	_, err := OpenStore(dir, StoreOptions{})
	wantReason(t, err, ReasonUnavailable)
	link := filepath.Join(root, "link")
	check(t, os.Symlink(dir, link))
	_, err = OpenStore(link, StoreOptions{})
	wantReason(t, err, ReasonUnavailable)
	path := filepath.Join(root, "file")
	file, _ := admins(t, "admin")
	writeAdmins(t, path, file)
	fileLink := filepath.Join(root, "file-link")
	check(t, os.Symlink(path, fileLink))
	check(t, os.Chmod(path, 0o644))
	for _, input := range []string{path, fileLink} {
		_, err = s.BootstrapKeys(input)
		wantReason(t, err, ReasonInvalidArgument)
		wantReason(t, s.RecoverAdminKeys(input), ReasonInvalidArgument)
		_, err = LoadSecretKeyFile(input)
		wantReason(t, err, ReasonKeyMaterialUnavailable)
	}
	check(t, os.Chmod(path, 0o600))
	for _, data := range []string{`{"keys":[],"keys":[]}`, `{"extra":1}`, "null", strings.Repeat("x", MaxKeyFileBytes+1)} {
		writeFile(t, path, []byte(data))
		_, err = s.BootstrapKeys(path)
		wantReason(t, err, ReasonInvalidArgument)
	}
	check(t, s.Close())
	check(t, os.Chmod(dir, 0o755))
	_, err = OpenStore(dir, StoreOptions{})
	wantReason(t, err, ReasonUnavailable)
	check(t, os.Chmod(dir, 0o700))
	for _, raw := range []string{
		"{", "{}", `{"keys":{},"nonces":{},"mutations":{},"extra":1}`,
		`{"keys":{},"keys":{},"nonces":{},"mutations":{}}`, `{"keys":{},"nonces":{"bad":{}},"mutations":{}}`,
	} {
		writeFile(t, filepath.Join(dir, stateName), []byte(raw))
		_, err = OpenStore(dir, StoreOptions{})
		wantReason(t, err, ReasonUnavailable)
	}
}

func TestAdminRecovery(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir, StoreOptions{})
	bootstrap(t, s)
	path := filepath.Join(t.TempDir(), "replacement")
	for i := range 7 {
		file, _ := admins(t, "new")
		switch i {
		case 0:
			file.Keys[0].Principal = ReservedLocalActor
		case 1:
			file.Keys[0].KeyID = ReservedKeyID
		case 2:
			file.Keys[0].Principal = "bob"
		case 3:
			file.Keys[0].PublicKey = file.Keys[1].PublicKey + " other"
		case 4:
			old, _ := s.active("key1")
			file.Keys[0].PublicKey = old.PublicKey
		case 5:
			file.Keys[0].KeyID = "key2"
		case 6:
			file.Keys[0].Role = RoleOperator
		}
		writeAdmins(t, path, file)
		if err := s.RecoverAdminKeys(path); err == nil {
			t.Fatalf("accepted invalid replacement %d", i)
		}
		if _, ok := s.active("key1"); !ok || len(s.state.Keys) != 2 {
			t.Fatal("failed recovery changed registry")
		}
	}
	page, err := s.ListAuditRecords(AuditQuery{Action: string(recoverKeys)})
	check(t, err)
	if len(page.Items) != 7 || page.Items[0].Outcome != AuditDenied {
		t.Fatal("missing denied recovery")
	}
	file, _ := admins(t, "new")
	writeAdmins(t, path, file)
	check(t, s.RecoverAdminKeys(path))
	check(t, s.Close())
	s = openTest(t, dir, StoreOptions{})
	if _, ok := s.active("key1"); ok {
		t.Fatal("old admin active")
	}
	if _, ok := s.active("new1"); !ok {
		t.Fatal("replacement missing")
	}
	keys, err := s.ListKeys(2, "")
	check(t, err)
	more, err := s.ListKeys(2, keys.NextCursor)
	check(t, err)
	if len(keys.Items) != 2 || len(more.Items) != 2 || more.NextCursor != "" || keys.Items[1].RequestID <= more.Items[0].RequestID {
		t.Fatal("unstable key pages")
	}
	_, err = s.ListKeys(501, "")
	wantReason(t, err, ReasonInvalidArgument)
	_, err = s.ListKeys(0, "bad")
	wantReason(t, err, ReasonCursorInvalid)
}

func TestPageViolations(t *testing.T) {
	s := openTest(t, t.TempDir(), StoreOptions{})
	raw, err := json.Marshal(cursor{Filter: emptyDigest, After: position{Time: instant(), ID: idemID}})
	check(t, err)
	mismatch := base64.RawURLEncoding.EncodeToString(raw)
	for _, tc := range []struct {
		token  string
		reason ErrorReason
		want   FieldViolation
	}{
		{"", ReasonInvalidArgument, FieldViolation{"limit", ViolationOutOfRange, "must be within permitted page size"}},
		{
			strings.Repeat("a", MaxCursorBytes+1), ReasonCursorInvalid,
			FieldViolation{"cursor", ViolationTooLong, "exceeds maximum cursor length"},
		},
		{"!", ReasonCursorInvalid, FieldViolation{"cursor", ViolationInvalidFormat, "cursor is malformed"}},
		{"e30", ReasonCursorInvalid, FieldViolation{"cursor", ViolationInvalidFormat, "cursor is malformed"}},
		{
			mismatch, ReasonCursorInvalid,
			FieldViolation{"cursor", ViolationInvalidValue, "cursor does not match query filters"},
		},
	} {
		keysLimit, auditLimit := 0, 0
		if tc.token == "" {
			keysLimit, auditLimit = MaxKeysLimit+1, MaxAuditLimit+1
		}
		_, keysErr := s.ListKeys(keysLimit, tc.token)
		_, auditErr := s.ListAuditRecords(AuditQuery{Limit: auditLimit, Cursor: tc.token})
		for name, listErr := range map[string]error{"ListKeys": keysErr, "ListAuditRecords": auditErr} {
			var problem *Error
			if !errors.As(listErr, &problem) || problem.Reason != tc.reason {
				t.Fatalf("%s: got %v, want %s", name, listErr, tc.reason)
			}
			got := problem.Problem(idemID).Errors
			if len(got) != 1 || got[0] != tc.want {
				t.Fatalf("%s: got %+v, want %+v", name, got, tc.want)
			}
		}
	}
}

func TestEnrollmentAndCapacity(t *testing.T) {
	now := instant()
	s := openTest(t, t.TempDir(), StoreOptions{Clock: func() time.Time { return now }})
	line, _ := keyPair(t)
	for _, req := range []KeyRequest{
		{ReservedLocalActor, RoleViewer, AuthSchemeEd25519, line},
		{"alice", RoleViewer, "unknown", ""},
		{"alice", RoleKeyAdmin, AuthSchemeHKDFHMACSHA256, ""},
		{"alice", RoleApprover, AuthSchemeHKDFHMACSHA256, ""},
		{"alice", RoleViewer, AuthSchemeHKDFHMACSHA256, line},
		{"alice", RoleViewer, AuthSchemeEd25519, "bad"},
	} {
		_, err := s.RequestKey("admin", req)
		wantReason(t, err, ReasonInvalidArgument)
	}
	req := KeyRequest{"ci", RoleViewer, AuthSchemeHKDFHMACSHA256, ""}
	pending, err := s.RequestKey("alice", req)
	check(t, err)
	req.Role = RoleOperator
	_, err = s.RequestKey("bob", req)
	wantReason(t, err, ReasonAlreadyExists)
	_, err = s.ApproveKey(pending.RequestID, "alice")
	wantReason(t, err, ReasonSoDSamePrincipal)
	now = now.Add(KeyRequestTTL)
	_, err = s.ApproveKey(pending.RequestID, "bob")
	wantReason(t, err, ReasonRequestExpired)
	_, err = s.ApproveKey("absent", "bob")
	wantReason(t, err, ReasonNotFound)
	_, err = s.GetKeyRequest("absent")
	wantReason(t, err, ReasonNotFound)
	ed, err := s.RequestKey("alice", KeyRequest{"ci", RoleOperator, AuthSchemeEd25519, line})
	check(t, err)
	active, err := s.ApproveKey(ed.RequestID, "bob")
	check(t, err)
	_, err = s.ApproveKey(ed.RequestID, "bob")
	wantReason(t, err, ReasonRequestNotPending)
	check(t, s.RevokeKey(active.KeyID))
	wantReason(t, s.RevokeKey(active.KeyID), ReasonNotFound)
	for i := range MaxActiveAndPendingKeys - 1 {
		id := uuid.NewString()
		s.state.Keys[id] = KeyRecord{
			RequestID: id, CreatedAt: now, ExpiresAt: now.Add(KeyRequestTTL), RequestedBy: "alice",
			Principal: fmt.Sprintf("ci-%d", i), Role: RoleViewer, AuthScheme: AuthSchemeHKDFHMACSHA256, State: KeyStatePending,
		}
	}
	_, err = s.RequestKey("alice", req)
	check(t, err)
	_, err = s.RequestKey("alice", req)
	wantReason(t, err, ReasonResourceExhausted)
}

func TestAuditRecoveryAndPagination(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir, StoreOptions{})
	bootstrap(t, s)
	now := instant()
	rec := AuditRecord{
		Actor: "alice", KeyID: "key1", Operation: OpRequestKey, Action: "keys request-add",
		WireProtocol: WireProtocolHTTPJSON, Outcome: AuditStarted,
	}
	for i := range 4 {
		rec.RecordedAt = now.Add(time.Duration(i) * time.Second)
		check(t, s.AppendAudit(rec))
	}
	rec.KeyID = ""
	wantReason(t, s.AppendAudit(rec), ReasonInvalidArgument)
	rec.WireProtocol = WireProtocolLocal
	wantReason(t, s.AppendAudit(rec), ReasonInvalidArgument)
	info, err := s.audit.Stat()
	check(t, err)
	local := AuditRecord{
		Actor: ReservedLocalActor, Operation: recoverKeys, Action: string(recoverKeys), WireProtocol: WireProtocolLocal,
		RecordedAt: now, RequestID: uuid.NewString(), RecordID: uuid.NewString(), Outcome: AuditAllowed,
	}
	s.state.Pending = &auditCommit{Offset: info.Size(), Record: local}
	check(t, s.save())
	raw, err := json.Marshal(local)
	check(t, err)
	check(t, s.writeAudit(raw[:10]))
	check(t, s.Close())
	s = openTest(t, dir, StoreOptions{})
	page, err := s.ListAuditRecords(AuditQuery{Actor: ReservedLocalActor})
	check(t, err)
	if len(page.Items) != 2 || s.state.Pending != nil {
		t.Fatal("audit recovery failed")
	}
	q := AuditQuery{Actor: "alice", Action: "keys request-add", Since: now.Add(time.Second), Until: now.Add(3 * time.Second), Limit: 1}
	page, err = s.ListAuditRecords(q)
	check(t, err)
	if len(page.Items) != 1 || !page.Items[0].RecordedAt.Equal(now.Add(2*time.Second)) || page.NextCursor == "" {
		t.Fatal("wrong first page")
	}
	q.Cursor = page.NextCursor
	page, err = s.ListAuditRecords(q)
	check(t, err)
	if len(page.Items) != 1 || !page.Items[0].RecordedAt.Equal(q.Since) || page.NextCursor != "" {
		t.Fatal("wrong second page")
	}
	q.Actor = "bob"
	_, err = s.ListAuditRecords(q)
	wantReason(t, err, ReasonCursorInvalid)
	for _, q.Cursor = range []string{"!", strings.Repeat("a", 513)} {
		_, err = s.ListAuditRecords(q)
		wantReason(t, err, ReasonCursorInvalid)
	}
	log, err := os.ReadFile(filepath.Join(dir, "audit.ndjson"))
	check(t, err)
	if bytes.Contains(log, []byte("ssh-ed25519")) || bytes.Count(log, []byte("\n")) != 6 {
		t.Fatal("unexpected audit contents")
	}
	check(t, s.writeAudit([]byte("{")))
	_, err = s.ListAuditRecords(AuditQuery{})
	wantReason(t, err, ReasonUnavailable)
}

func TestSecretFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "master")
	writeFile(t, path, []byte(masterHex))
	check(t, os.Symlink(path, path+".link"))
	_, err := LoadSecretKeyFile(path + ".link")
	wantReason(t, err, ReasonKeyMaterialUnavailable)
	check(t, os.Chmod(path, 0o644))
	_, err = LoadSecretKeyFile(path)
	wantReason(t, err, ReasonKeyMaterialUnavailable)
}

func TestAuditRedaction(t *testing.T) {
	s := openTest(t, t.TempDir(), StoreOptions{})
	rec := AuditRecord{
		Actor: "alice", KeyID: "key1", Operation: OpStartRun, Action: "run",
		WireProtocol: WireProtocolHTTPJSON, Outcome: AuditFailed, ErrorReason: ReasonUnavailable,
		Reason: "master=" + masterHex, Resource: strings.ToUpper(macHex + macHex),
	}
	check(t, s.AppendAudit(rec))
	rec.ErrorReason = ErrorReason(masterHex)
	wantReason(t, s.AppendAudit(rec), ReasonInvalidArgument)
	page, err := s.ListAuditRecords(AuditQuery{})
	check(t, err)
	if len(page.Items) != 1 || page.Items[0].Reason != "[redacted]" || page.Items[0].Resource != "[redacted]" {
		t.Fatal("credential retained")
	}
}

func TestRevocationListeners(t *testing.T) {
	var got []string
	s := openTest(t, t.TempDir(), StoreOptions{OnKeyRevoked: func(id string) { got = append(got, id) }})
	s.OnRevoke(func(id string) { got = append(got, id) })
	bootstrap(t, s)
	page, err := s.ListKeys(2, "")
	check(t, err)
	id := page.Items[0].KeyID
	check(t, s.RevokeKey(id))
	if len(got) != 2 || got[0] != id || got[1] != id {
		t.Fatal(got)
	}
}

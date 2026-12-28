package client

import (
	"context"
	"encoding/json/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/ioplane/georoute/api/gen/georoute/v1"
)

const (
	maxKeys      = 500
	failedState  = "failed"
	approverRole = "approver"
	adminRole    = "key-admin"
	reasonField  = "reason"
	localAdmin   = "local-host-admin"
)

// AuditQuery filters audit records.
type AuditQuery struct {
	Since, Until, Actor, Action, Cursor string
	Limit                               uint32
}

// KeysQuery selects a page of keys.
type KeysQuery struct {
	Cursor string
	Limit  uint32
}

// KeyRequest describes a proposed key without secret material.
type KeyRequest struct {
	Subject    string `json:"subject"`
	Role       string `json:"role"`
	AuthScheme string `json:"auth_scheme"`
	PublicKey  string `json:"public_key,omitempty"`
	Reason     string `json:"reason"`
}

func validAction(s string) bool {
	return slices.Contains([]string{
		"run", "breaker request-override", "breaker approve-override",
		"breaker reject-override",
		"keys request-add",
		"keys approve-add",
		"keys revoke", "bootstrap.import_keys", "bootstrap.recover_keys",
	}, s)
}

var auditTimePattern = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?(Z|[+-]([01]\d|2[0-3]):[0-5]\d)$`)

func auditTime(s string) (*timestamppb.Timestamp, error) {
	if s == "" {
		return nil, nil //nolint:nilnil // An absent filter has no timestamp.
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || !auditTimePattern.MatchString(s) || !timestamppb.New(t).IsValid() {
		return nil, ErrInput
	}
	return timestamppb.New(t), nil
}

func pageLimit(n uint32) uint32 {
	if n == 0 {
		return 100
	}
	return n
}

func restTime(ts *timestamppb.Timestamp) string {
	if ts == nil {
		return ""
	}
	return ts.AsTime().Format(time.RFC3339)
}

// Audit lists matching audit records.
func (c *Client) Audit(ctx context.Context, q AuditQuery) (Result, error) {
	since, err := auditTime(q.Since)
	if err != nil {
		return nil, err
	}
	until, err := auditTime(q.Until)
	if err != nil || since != nil && until != nil && since.AsTime().After(until.AsTime()) ||
		q.Actor != "" && !responseName.MatchString(q.Actor) || q.Action != "" && !validAction(q.Action) ||
		q.Limit > maxItems || !cursorPattern.MatchString(q.Cursor) {
		return nil, ErrInput
	}
	if c.web != nil && (since.GetNanos() != 0 || until.GetNanos() != 0) {
		return nil, ErrInput
	}
	q.Limit = pageLimit(q.Limit)
	return c.invoke(ctx, call{
		method: pb.ControlPlaneService_ListAuditRecords_FullMethodName,
		path: "/v1/audit" + query("since", restTime(since), "until", restTime(until), "actor", q.Actor, "action", q.Action,
			"limit", strconv.Itoa(int(q.Limit)), "cursor", q.Cursor),
		in: &pb.ListAuditRecordsRequest{
			Since: since, Until: until, Actor: q.Actor, Action: q.Action,
			Limit: q.Limit, Cursor: q.Cursor,
		},
		out: &pb.ListAuditRecordsResponse{},
	})
}

// KeysList lists registered keys and requests.
func (c *Client) KeysList(ctx context.Context, q KeysQuery) (Result, error) {
	if q.Limit > maxKeys || !cursorPattern.MatchString(q.Cursor) {
		return nil, ErrInput
	}
	q.Limit = pageLimit(q.Limit)
	return c.invoke(ctx, call{
		method: pb.ControlPlaneService_ListKeys_FullMethodName,
		path:   "/v1/keys" + query("limit", strconv.Itoa(int(q.Limit)), "cursor", q.Cursor),
		in:     &pb.ListKeysRequest{Limit: q.Limit, Cursor: q.Cursor}, out: &pb.ListKeysResponse{},
	})
}

func validReason(s string) bool {
	return s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= 256 &&
		strings.IndexFunc(s, unicode.IsControl) < 0
}

func (c *Client) mutate(ctx context.Context, r call, reason string, payload any) (Result, error) {
	if !validReason(reason) || !validUUID(r.key) {
		return nil, ErrInput
	}
	if payload == nil {
		payload = map[string]string{reasonField: reason}
	}
	body, err := json.Marshal(payload, json.Deterministic(true))
	if err != nil {
		return nil, ErrInput
	}
	r.body = body
	return c.invoke(ctx, r)
}

// BreakerRequestOverride requests an exception for a candidate digest.
func (c *Client) BreakerRequestOverride(ctx context.Context, key, digest, reason, idempotencyKey string,
) (Result, error) {
	k, err := parseBreakerKey(key)
	if err != nil || !digestPattern.MatchString(digest) {
		return nil, ErrInput
	}
	parts := strings.Split(key, "/")
	return c.mutate(ctx, call{
		method: pb.ControlPlaneService_RequestBreakerOverride_FullMethodName,
		path:   "/v1/breaker/overrides",
		key:    idempotencyKey,
		in: &pb.RequestBreakerOverrideRequest{
			Key: k, CandidateSha256: digest,
			Reason: reason,
		},
		out: &pb.RequestBreakerOverrideResponse{},
	}, reason,
		map[string]any{
			"key":              breakerKey{parts[0], parts[1], parts[2], parts[3], parts[4]},
			"candidate_sha256": digest, reasonField: reason,
		})
}

// BreakerApproveOverride approves an override request.
func (c *Client) BreakerApproveOverride(ctx context.Context, id, reason, key string) (Result, error) {
	if !validUUID(id) {
		return nil, ErrInput
	}
	return c.mutate(ctx, call{
		method: pb.ControlPlaneService_ApproveBreakerOverride_FullMethodName,
		path:   "/v1/breaker/overrides/" + id + "/approve",
		key:    key,
		in: &pb.ApproveBreakerOverrideRequest{
			RequestId: id,
			Reason:    reason,
		},
		out: &pb.ApproveBreakerOverrideResponse{},
	}, reason, nil)
}

func role(s string) pb.Role {
	if !slices.Contains([]string{"viewer", "operator", approverRole, "auditor", adminRole}, s) {
		return 0
	}
	return pb.Role(pb.Role_value["ROLE_"+strings.ToUpper(strings.ReplaceAll(s, "-", "_"))])
}

// ValidPublicKey checks the size and canonical OpenSSH Ed25519 encoding.
func ValidPublicKey(s string) bool {
	if len(s) > 4096 || !utf8.ValidString(s) || strings.IndexFunc(s, unicode.IsControl) >= 0 ||
		!strings.HasPrefix(s, "ssh-ed25519 ") {
		return false
	}
	k, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(s))
	return err == nil && k.Type() == ssh.KeyAlgoED25519 && len(opts) == 0 && len(rest) == 0 && canonicalKey(s, k)
}

func canonicalKey(s string, k ssh.PublicKey) bool {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	return s == line || strings.HasPrefix(s, line+" ") && len(s) > len(line)+1
}

// KeysRequestAdd requests registration of a key.
func (c *Client) KeysRequestAdd(ctx context.Context, v KeyRequest, key string) (Result, error) {
	if !responseName.MatchString(v.Subject) || v.Subject == localAdmin || role(v.Role) == 0 {
		return nil, ErrInput
	}
	scheme := pb.AuthScheme_AUTH_SCHEME_ED25519
	switch v.AuthScheme {
	case "", signatureScheme:
		v.AuthScheme = signatureScheme
		if !ValidPublicKey(v.PublicKey) {
			return nil, ErrInput
		}
	case macScheme:
		if v.PublicKey != "" || v.Role == approverRole || v.Role == adminRole {
			return nil, ErrInput
		}
		scheme = pb.AuthScheme_AUTH_SCHEME_HKDF_HMAC_SHA256
	default:
		return nil, ErrInput
	}
	return c.mutate(ctx, call{
		method: pb.ControlPlaneService_RequestKey_FullMethodName, path: "/v1/keys", key: key,
		in: &pb.RequestKeyRequest{
			Subject: v.Subject, Role: role(v.Role), PublicKey: v.PublicKey, AuthScheme: scheme,
			Reason: v.Reason,
		},
		out: &pb.RequestKeyResponse{},
	}, v.Reason, v)
}

// KeysApproveAdd approves a key request.
func (c *Client) KeysApproveAdd(ctx context.Context, id, reason, key string) (Result, error) {
	if !validUUID(id) {
		return nil, ErrInput
	}
	return c.mutate(ctx, call{
		method: pb.ControlPlaneService_ApproveKey_FullMethodName,
		path:   "/v1/key-requests/" + id + "/approve",
		key:    key,
		in:     &pb.ApproveKeyRequest{RequestId: id, Reason: reason}, out: &pb.ApproveKeyResponse{},
	}, reason, nil)
}

// KeysRevoke revokes a registered key.
func (c *Client) KeysRevoke(ctx context.Context, id, reason, key string) (Result, error) {
	if !responseName.MatchString(id) {
		return nil, ErrInput
	}
	return c.mutate(ctx, call{
		method: pb.ControlPlaneService_RevokeKey_FullMethodName,
		path:   "/v1/keys/" + id + "/revoke",
		key:    key,
		in:     &pb.RevokeKeyRequest{KeyId: id, Reason: reason}, out: &pb.RevokeKeyResponse{},
	}, reason, nil)
}

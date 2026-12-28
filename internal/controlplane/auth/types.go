// Package auth implements the shared control plane security policy and durable registry.
package auth

import "time"

// Role is the single permission set assigned to a principal.
type Role string

// AuthScheme identifies the signature algorithm bound to a key.
//
//nolint:revive // AuthScheme matches the public contract.
type AuthScheme string

// WireProtocol distinguishes transport encodings and host events.
type WireProtocol string

// KeyState is the lifecycle state of a key request or key.
type KeyState string

// AuditOutcome describes a durable audit event.
type AuditOutcome string

// Operation names a full Protobuf method or a local registry event.
type Operation string

// Wire values defined by the control plane contract.
const (
	RoleViewer   Role = "viewer"
	RoleOperator Role = "operator"
	RoleApprover Role = "approver"
	RoleAuditor  Role = "auditor"
	RoleKeyAdmin Role = "key-admin"

	AuthSchemeEd25519        AuthScheme = "ed25519"
	AuthSchemeHKDFHMACSHA256 AuthScheme = "hkdf-hmac-sha256"

	WireProtocolHTTPJSON     WireProtocol = "http-json"
	WireProtocolGRPCProtobuf WireProtocol = "grpc-protobuf"
	WireProtocolLocal        WireProtocol = "local"

	KeyStatePending KeyState = "pending"
	KeyStateActive  KeyState = "active"
	KeyStateRevoked KeyState = "revoked"
	KeyStateExpired KeyState = "expired"

	AuditStarted   AuditOutcome = "started"
	AuditSucceeded AuditOutcome = "succeeded"
	AuditFailed    AuditOutcome = "failed"
	AuditDenied    AuditOutcome = "denied"
	AuditAllowed   AuditOutcome = "allowed"
)

// Signed request domains and resource bounds.
const (
	ReservedLocalActor       = "local-host-admin"
	ReservedKeyID            = "requests"
	RequestVersion           = "georoute-control-request-v1"
	SSHSIGNamespace          = "georoute-control-v1"
	HKDFInfo                 = RequestVersion
	MaxBodyBytes             = 64 << 10
	MaxHeaderBlockBytes      = 16 << 10
	MaxPublicKeyBytes        = 4096
	MaxKeyFileBytes          = 64 << 10
	MaxSecretFileBytes       = 65
	ClockSkewWindow          = 60 * time.Second
	MinNonceTTL              = 120 * time.Second
	MinIdempotencyTTL        = 24 * time.Hour
	KeyRequestTTL            = 15 * time.Minute
	MaxNonces                = 65536
	MaxIdempotencyRecords    = 65536
	MaxActiveAndPendingKeys  = 1000
	PerPrincipalQuotaDivisor = 4
	MaxFieldViolations       = 32
	DefaultAuditLimit        = 100
	MaxAuditLimit            = 1000
	DefaultKeysLimit         = 100
	MaxKeysLimit             = 500
	MaxCursorBytes           = 512
)

const service = "georoute.v1.ControlPlaneService."

// Remote operations are independent of the generated transport bindings.
const (
	OpGetHealth              Operation = service + "GetHealth"
	OpGetStatus              Operation = service + "GetStatus"
	OpGetPrincipal           Operation = service + "GetPrincipal"
	OpStartRun               Operation = service + "StartRun"
	OpGetRun                 Operation = service + "GetRun"
	OpListPrefixes           Operation = service + "ListPrefixes"
	OpListBreakerBaselines   Operation = service + "ListBreakerBaselines"
	OpGetBreakerBaseline     Operation = service + "GetBreakerBaseline"
	OpListBreakerRequests    Operation = service + "ListBreakerRequests"
	OpRequestBreakerOverride Operation = service + "RequestBreakerOverride"
	OpGetBreakerOverride     Operation = service + "GetBreakerOverride"
	OpApproveBreakerOverride Operation = service + "ApproveBreakerOverride"
	OpRejectBreakerOverride  Operation = service + "RejectBreakerOverride"
	OpListTargets            Operation = service + "ListTargets"
	OpGetTarget              Operation = service + "GetTarget"
	OpListAuditRecords       Operation = service + "ListAuditRecords"
	OpListKeys               Operation = service + "ListKeys"
	OpRequestKey             Operation = service + "RequestKey"
	OpGetKeyRequest          Operation = service + "GetKeyRequest"
	OpApproveKey             Operation = service + "ApproveKey"
	OpRevokeKey              Operation = service + "RevokeKey"
	OpWatchEvents            Operation = service + "WatchEvents"
)

// Valid reports whether the role is defined.
func (r Role) Valid() bool {
	return r == RoleViewer || r == RoleOperator || r == RoleAuditor || r == RoleApprover || r == RoleKeyAdmin
}

// IsAutomationForbidden identifies roles restricted to human signers.
func (r Role) IsAutomationForbidden() bool {
	return r == RoleApprover || r == RoleKeyAdmin
}

// IsRemote reports whether the transport carries signed requests.
func (w WireProtocol) IsRemote() bool {
	return w == WireProtocolHTTPJSON || w == WireProtocolGRPCProtobuf
}

// Principal identifies the authenticated actor.
type Principal struct {
	ID         string     `json:"id"`
	KeyID      string     `json:"key_id"`
	Role       Role       `json:"role"`
	AuthScheme AuthScheme `json:"auth_scheme"`
}

// KeyRecord contains public registry metadata only.
type KeyRecord struct {
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at,omitzero"`
	RevokedAt   time.Time  `json:"revoked_at,omitzero"`
	KeyID       string     `json:"key_id,omitempty"`
	RequestID   string     `json:"request_id"`
	Principal   string     `json:"principal"`
	Role        Role       `json:"role"`
	AuthScheme  AuthScheme `json:"auth_scheme"`
	PublicKey   string     `json:"public_key,omitempty"`
	State       KeyState   `json:"state"`
	RequestedBy string     `json:"requested_by"`
	ApprovedBy  string     `json:"approved_by,omitempty"`
}

// BootstrapKeyEntry defines a host-provisioned administrator.
type BootstrapKeyEntry struct {
	KeyID      string     `json:"key_id"`
	Principal  string     `json:"principal"`
	Role       Role       `json:"role"`
	AuthScheme AuthScheme `json:"auth_scheme"`
	PublicKey  string     `json:"public_key"`
}

// BootstrapFile contains the complete offline import.
type BootstrapFile struct {
	Keys []BootstrapKeyEntry `json:"keys"`
}

// AuditRecord contains only public event fields.
type AuditRecord struct {
	RecordID     string       `json:"record_id"`
	RecordedAt   time.Time    `json:"recorded_at"`
	Actor        string       `json:"actor"`
	KeyID        string       `json:"key_id"`
	Action       string       `json:"action,omitempty"`
	Operation    Operation    `json:"operation"`
	Outcome      AuditOutcome `json:"outcome"`
	ErrorReason  ErrorReason  `json:"error_reason,omitempty"`
	Reason       string       `json:"reason,omitempty"`
	RequestID    string       `json:"request_id"`
	WireProtocol WireProtocol `json:"wire_protocol"`
	Resource     string       `json:"resource,omitempty"`
}

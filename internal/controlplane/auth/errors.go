package auth

import (
	"net/http"
	"slices"
	"strings"

	"google.golang.org/grpc/codes"
)

// ErrorReason is the transport-independent failure identifier.
type ErrorReason string

// Error reasons correspond to types.proto without its enum prefix.
const (
	ReasonInvalidArgument          ErrorReason = "INVALID_ARGUMENT"
	ReasonIdempotencyKeyInvalid    ErrorReason = "IDEMPOTENCY_KEY_INVALID"
	ReasonCursorInvalid            ErrorReason = "CURSOR_INVALID"
	ReasonContentEncodingForbidden ErrorReason = "CONTENT_ENCODING_FORBIDDEN"
	ReasonUnsupportedMediaType     ErrorReason = "UNSUPPORTED_MEDIA_TYPE"
	ReasonPayloadTooLarge          ErrorReason = "PAYLOAD_TOO_LARGE"
	ReasonAuthenticationFailed     ErrorReason = "AUTHENTICATION_FAILED"
	ReasonNonceReused              ErrorReason = "NONCE_REUSED"
	ReasonPermissionDenied         ErrorReason = "PERMISSION_DENIED"
	ReasonSoDSamePrincipal         ErrorReason = "SOD_SAME_PRINCIPAL"
	ReasonNotFound                 ErrorReason = "NOT_FOUND"
	ReasonAlreadyExists            ErrorReason = "ALREADY_EXISTS"
	ReasonRunInProgress            ErrorReason = "RUN_IN_PROGRESS"
	ReasonIdempotencyInProgress    ErrorReason = "IDEMPOTENCY_IN_PROGRESS"
	ReasonIdempotencyKeyReused     ErrorReason = "IDEMPOTENCY_KEY_REUSED"
	ReasonRequestNotPending        ErrorReason = "REQUEST_NOT_PENDING"
	ReasonRequestExpired           ErrorReason = "REQUEST_EXPIRED"
	ReasonCandidateMismatch        ErrorReason = "CANDIDATE_MISMATCH"
	ReasonOverrideForbidden        ErrorReason = "OVERRIDE_FORBIDDEN"
	ReasonBreakerBlocked           ErrorReason = "BREAKER_BLOCKED"
	ReasonResourceExhausted        ErrorReason = "RESOURCE_EXHAUSTED"
	ReasonInternal                 ErrorReason = "INTERNAL"
	ReasonOutcomeUnknown           ErrorReason = "OUTCOME_UNKNOWN"
	ReasonUnavailable              ErrorReason = "UNAVAILABLE"
	ReasonDeadlineExceeded         ErrorReason = "DEADLINE_EXCEEDED"
	ReasonKeyMaterialUnavailable   ErrorReason = "KEY_MATERIAL_UNAVAILABLE"
)

// ViolationCode identifies a failed input constraint.
type ViolationCode string

// Stable field violation codes.
const (
	ViolationRequired      ViolationCode = "REQUIRED"
	ViolationForbidden     ViolationCode = "FORBIDDEN"
	ViolationInvalidFormat ViolationCode = "INVALID_FORMAT"
	ViolationInvalidValue  ViolationCode = "INVALID_VALUE"
	ViolationOutOfRange    ViolationCode = "OUT_OF_RANGE"
	ViolationTooLong       ViolationCode = "TOO_LONG"
	ViolationDuplicate     ViolationCode = "DUPLICATE"
	ViolationUnknown       ViolationCode = "UNKNOWN"
)

// FieldViolation describes a constraint without the rejected value.
type FieldViolation struct {
	Field   string        `json:"field"`
	Code    ViolationCode `json:"code"`
	Message string        `json:"message"`
}

// ProblemDetails is the RFC 9457 HTTP representation.
type ProblemDetails struct {
	Type      string           `json:"type"`
	Title     string           `json:"title"`
	Detail    string           `json:"detail"`
	Instance  string           `json:"instance"`
	Reason    ErrorReason      `json:"reason"`
	RequestID string           `json:"request_id"`
	Errors    []FieldViolation `json:"errors,omitempty"`
	Status    int              `json:"status"`
}

// Error contains only safe client-facing descriptions.
type Error struct {
	Reason     ErrorReason
	Detail     string
	Violations []FieldViolation
}

func failure(reason ErrorReason) *Error {
	return &Error{Reason: reason, Detail: strings.ToLower(strings.ReplaceAll(string(reason), "_", " "))}
}

func (e *Error) Error() string {
	return string(e.Reason) + ": " + e.Detail
}

// HTTPStatus returns the corresponding HTTP response status.
func (e *Error) HTTPStatus() int {
	status, _ := e.Reason.mapping()

	return status
}

// GRPCCode returns false for HTTP-only errors.
func (e *Error) GRPCCode() (codes.Code, bool) {
	_, code := e.Reason.mapping()

	return code, code != codes.Unknown
}

// TypeURN identifies the problem independently of its instance.
func (e *Error) TypeURN() string {
	return "urn:georoute:problem:" + strings.ToLower(strings.ReplaceAll(string(e.Reason), "_", "-"))
}

// Problem constructs a bounded response without internal diagnostics.
func (e *Error) Problem(requestID string) ProblemDetails {
	status := e.HTTPStatus()
	p := ProblemDetails{
		Type: e.TypeURN(), Title: http.StatusText(status), Status: status, Detail: e.Detail,
		Instance: "urn:uuid:" + requestID, Reason: e.Reason, RequestID: requestID,
	}
	if status == http.StatusBadRequest {
		p.Errors = slices.Clone(e.Violations[:min(len(e.Violations), MaxFieldViolations)])
	}

	return p
}

func (r ErrorReason) mapping() (int, codes.Code) {
	switch r {
	case ReasonInvalidArgument, ReasonIdempotencyKeyInvalid, ReasonCursorInvalid:
		return 400, codes.InvalidArgument
	case ReasonContentEncodingForbidden:
		return 400, codes.Unknown
	case ReasonAuthenticationFailed, ReasonNonceReused:
		return 401, codes.Unauthenticated
	case ReasonPermissionDenied, ReasonSoDSamePrincipal:
		return 403, codes.PermissionDenied
	case ReasonNotFound:
		return 404, codes.NotFound
	case ReasonAlreadyExists:
		return 409, codes.AlreadyExists
	case ReasonRunInProgress, ReasonIdempotencyInProgress:
		return 409, codes.Aborted
	case ReasonIdempotencyKeyReused:
		return 409, codes.FailedPrecondition
	case ReasonRequestNotPending, ReasonRequestExpired, ReasonCandidateMismatch,
		ReasonOverrideForbidden, ReasonBreakerBlocked, ReasonKeyMaterialUnavailable:
		return 412, codes.FailedPrecondition
	case ReasonPayloadTooLarge:
		return 413, codes.ResourceExhausted
	default:
		return r.otherMapping()
	}
}

func (r ErrorReason) otherMapping() (int, codes.Code) {
	switch r {
	case ReasonUnsupportedMediaType:
		return 415, codes.Unknown
	case ReasonResourceExhausted:
		return 429, codes.ResourceExhausted
	case ReasonInternal, ReasonOutcomeUnknown:
		return 500, codes.Internal
	case ReasonUnavailable:
		return 503, codes.Unavailable
	case ReasonDeadlineExceeded:
		return 504, codes.DeadlineExceeded
	default:
		return http.StatusInternalServerError, codes.Unknown
	}
}

func (r ErrorReason) valid() bool {
	status, code := r.mapping()

	return status != http.StatusInternalServerError || code != codes.Unknown
}

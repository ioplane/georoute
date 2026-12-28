// Package controlplane implements the shared signed control plane.
package controlplane

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/language"

	"github.com/ioplane/georoute/internal/controlplane/auth"
)

type (
	// AuditQuery filters stored audit records.
	AuditQuery = auth.AuditQuery
	// Authenticator verifies signed control plane requests.
	Authenticator = auth.Authenticator
	// BootstrapFile contains the initial administrator keys.
	BootstrapFile = auth.BootstrapFile
	// BootstrapKeyEntry describes one administrator key.
	BootstrapKeyEntry = auth.BootstrapKeyEntry
	// Error carries a public operation failure reason.
	Error = auth.Error
	// ErrorReason identifies a control plane failure.
	ErrorReason = auth.ErrorReason
)

// Store limits, bootstrap values and failure reasons used by the daemon.
const (
	AuditDenied       = auth.AuditDenied
	AuthSchemeEd25519 = auth.AuthSchemeEd25519
	DefaultAuditLimit = auth.DefaultAuditLimit
	MaxAuditLimit     = auth.MaxAuditLimit
	MinIdempotencyTTL = auth.MinIdempotencyTTL
	RoleKeyAdmin      = auth.RoleKeyAdmin

	ReasonBreakerBlocked   = auth.ReasonBreakerBlocked
	ReasonCursorInvalid    = auth.ReasonCursorInvalid
	ReasonInternal         = auth.ReasonInternal
	ReasonInvalidArgument  = auth.ReasonInvalidArgument
	ReasonNotFound         = auth.ReasonNotFound
	ReasonOutcomeUnknown   = auth.ReasonOutcomeUnknown
	ReasonPermissionDenied = auth.ReasonPermissionDenied
	ReasonRunInProgress    = auth.ReasonRunInProgress
	ReasonUnavailable      = auth.ReasonUnavailable
)

// OpenStore opens the daemon's control plane state.
func OpenStore(dir, secretsDir string) (*auth.Store, error) {
	store, err := auth.OpenStore(dir, auth.StoreOptions{SecretsDir: secretsDir})
	if err != nil {
		return nil, fmt.Errorf("open control plane store: %w", err)
	}
	return store, nil
}

// NewError returns an operation failure with a stable public reason.
func NewError(reason ErrorReason) *Error {
	return problem(reason)
}

// BodyDigestHex computes the digest used for candidates and cursors.
func BodyDigestHex(body []byte) string {
	return auth.BodyDigestHex(body)
}

// Operations exposes only daemon-managed resources.
//
//nolint:interfacebloat // ADR-0007 defines this shared transport interface.
type Operations interface {
	Health(ctx context.Context) (Health, error)
	Status(ctx context.Context, country string) ([]CountryStatus, error)
	StartRun(ctx context.Context, req RunRequest) (Run, error)
	Run(ctx context.Context, runID string) (Run, error)
	Prefixes(ctx context.Context, query PrefixQuery) (PrefixPage, error)
	BreakerBaselines(ctx context.Context, filter BreakerFilter) ([]BreakerBaseline, error)
	BreakerBaseline(ctx context.Context, key BreakerKey) (BreakerBaseline, error)
	GrantOverride(ctx context.Context, grant OverrideGrant) error
	Targets(ctx context.Context) ([]Target, error)
	Target(ctx context.Context, kind TargetKind) (Target, error)
	Watch(ctx context.Context, filter EventFilter, emit func(Event) error) error
}

type (
	// TargetKind identifies a configured publication target.
	TargetKind string
	// TargetMode selects rendering or application.
	TargetMode string
	// BreakerFilter limits baseline results to a country or target.
	BreakerFilter struct {
		Country string
		Target  TargetKind
	}
)

// PrefixQuery selects a page of published prefixes.
type PrefixQuery struct {
	Country, Family, Policy, Cursor string
	Limit                           int
}

// OverrideGrant binds one durable consumption to an approved candidate.
type OverrideGrant struct {
	Consume         func() error
	ExpiresAt       time.Time
	Key             BreakerKey
	RequestID       string
	CandidateSHA256 string
}

// KeyRequest requests a new public credential.
type KeyRequest struct {
	Subject    string          `json:"subject"`
	Role       auth.Role       `json:"role"`
	PublicKey  string          `json:"public_key,omitzero"`
	Reason     string          `json:"reason"`
	AuthScheme auth.AuthScheme `json:"auth_scheme"`
}

// BreakerThresholds reports exact configured limits.
type BreakerThresholds struct {
	MaxDropRatio          string `json:"max_drop_ratio"`
	MaxChurnRatio         string `json:"max_churn_ratio,omitzero"`
	MaxBaselineAgeSeconds int    `json:"max_baseline_age_seconds"`
}

// BreakerDecision records the most recent candidate evaluation.
type BreakerDecision struct {
	DecidedAt       time.Time `json:"decided_at"`
	Reason          string    `json:"reason"`
	DropRatio       string    `json:"drop_ratio,omitzero"`
	ChurnRatio      string    `json:"churn_ratio,omitzero"`
	CandidateSHA256 string    `json:"candidate_sha256"`
	Allowed         bool      `json:"allowed"`
	Overridden      bool      `json:"overridden"`
}

// BreakerBaseline pairs committed metadata with the latest decision.
type BreakerBaseline struct {
	RecordedAt   time.Time         `json:"recorded_at,omitzero"`
	LastDecision *BreakerDecision  `json:"last_decision,omitzero"`
	Key          BreakerKey        `json:"key"`
	AddrCount    string            `json:"addr_count,omitzero"`
	CoverSHA256  string            `json:"cover_sha256,omitzero"`
	Thresholds   BreakerThresholds `json:"thresholds"`
}

// BreakerOverride tracks a request through approval and consumption.
type BreakerOverride struct {
	RequestedAt     time.Time  `json:"requested_at"`
	ExpiresAt       time.Time  `json:"expires_at"`
	DecidedAt       time.Time  `json:"decided_at,omitzero"`
	Key             BreakerKey `json:"key"`
	RequestID       string     `json:"request_id"`
	CandidateSHA256 string     `json:"candidate_sha256"`
	State           string     `json:"state"`
	RequestedBy     string     `json:"requested_by"`
	RequestReason   string     `json:"request_reason"`
	DecidedBy       string     `json:"decided_by,omitzero"`
	DecisionReason  string     `json:"decision_reason,omitzero"`
}

// OverrideRequest identifies the blocked candidate and justification.
type OverrideRequest struct {
	Key             BreakerKey `json:"key"`
	CandidateSHA256 string     `json:"candidate_sha256"`
	Reason          string     `json:"reason"`
}

// BreakerEvent reports a decision or override transition.
type BreakerEvent struct {
	Key               BreakerKey       `json:"key"`
	Decision          *BreakerDecision `json:"decision,omitzero"`
	OverrideRequestID string           `json:"override_request_id"`
	OverrideState     string           `json:"override_state"`
}

// KeyEvent exposes key state without key material.
type KeyEvent struct {
	KeyID string        `json:"key_id"`
	State auth.KeyState `json:"state"`
}

// Event carries one typed notification.
type Event struct {
	OccurredAt time.Time     `json:"occurred_at"`
	Run        *Run          `json:"run,omitzero"`
	Breaker    *BreakerEvent `json:"breaker,omitzero"`
	Target     *Target       `json:"target,omitzero"`
	Key        *KeyEvent     `json:"key,omitzero"`
	EventID    string        `json:"event_id"`
	Type       string        `json:"type"`
	Country    string        `json:"country"`
}

// EventFilter selects notifications by country and type.
type EventFilter struct {
	Country string   `json:"country"`
	Types   []string `json:"types"`
}

// Run describes one scheduled or requested cycle.
type Run struct {
	AcceptedAt    time.Time        `json:"accepted_at"`
	StartedAt     time.Time        `json:"started_at,omitzero"`
	FinishedAt    time.Time        `json:"finished_at,omitzero"`
	IPv4Prefixes  *int             `json:"ipv4_prefixes,omitzero"`
	IPv6Prefixes  *int             `json:"ipv6_prefixes,omitzero"`
	RunID         string           `json:"run_id"`
	Country       string           `json:"country"`
	Target        TargetKind       `json:"target"`
	State         string           `json:"state"`
	FailureReason auth.ErrorReason `json:"failure_reason,omitzero"`
	DryRun        bool             `json:"dry_run"`
}

// Target reports a configured destination and its last commit.
type Target struct {
	LastCommitAt time.Time  `json:"last_commit_at,omitzero"`
	LastRun      *Run       `json:"last_run,omitzero"`
	Target       TargetKind `json:"target"`
	Country      string     `json:"country"`
	Instance     string     `json:"instance"`
	Mode         TargetMode `json:"mode"`
}

// CountryStatus summarizes publication and readiness.
type CountryStatus struct {
	LastSuccessAt time.Time `json:"last_success_at,omitzero"`
	LastRun       *Run      `json:"last_run,omitzero"`
	Country       string    `json:"country"`
	Targets       []Target  `json:"targets"`
	IPv4Prefixes  int       `json:"ipv4_prefixes"`
	IPv6Prefixes  int       `json:"ipv6_prefixes"`
	Ready         bool      `json:"ready"`
}

// Prefix identifies a published network and its policy.
type Prefix struct {
	// Prefix identifies a published network and its policy.
	Prefix string `json:"prefix"`
	Family string `json:"family"`
	Policy string `json:"policy"`
}

// Health reports daemon liveness and readiness.
type Health struct {
	CheckedAt time.Time `json:"checked_at"`
	Live      bool      `json:"live"`
	Ready     bool      `json:"ready"`
}

// RunRequest selects a configured cycle without exposing daemon flags.
type RunRequest struct {
	Country string     `json:"country"`
	Target  TargetKind `json:"target"`
	Reason  string     `json:"reason"`
	DryRun  bool       `json:"dry_run"`
}

// PrefixPage belongs to one immutable publication.
type PrefixPage struct {
	NextCursor string   `json:"next_cursor"`
	RunID      string   `json:"run_id"`
	Items      []Prefix `json:"items"`
}

// BreakerKey identifies a single baseline slice.
type BreakerKey struct {
	Country  string     `json:"country"`
	Target   TargetKind `json:"target"`
	Instance string     `json:"instance"`
	Family   string     `json:"family"`
	Policy   string     `json:"policy"`
}

var (
	uuidPattern     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	namePattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	instancePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	digestPattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	cursorPattern   = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)
	countryPattern  = regexp.MustCompile(`^[A-Z]{2}$`)
)

func validState(v string) bool {
	return v == pending || v == approved || v == expired || v == rejected || v == consumed
}

func validCountry(v string) bool {
	r, err := language.ParseRegion(v)
	return err == nil && countryPattern.MatchString(v) && r.String() == v && r.IsCountry() && !r.IsPrivateUse() &&
		r.ISO3() != "ZZZ"
}

func validTarget(v TargetKind) bool {
	return v == "frr" || v == "gobgp-feed" || v == "file" || v == "iosxe" || v == "ocserv"
}
func validFamily(v string) bool { return v == "ipv4" || v == "ipv6" }
func validPolicy(v string) bool { return v == "201" || v == "202" || v == "203" }
func validateBreakerKey(v BreakerKey) error {
	switch {
	case !validCountry(v.Country):
		return countryError("key.country", v.Country)
	case !validTarget(v.Target):
		return fieldError("key.target", string(v.Target), auth.ViolationInvalidValue)
	case !instancePattern.MatchString(v.Instance):
		return fieldError("key.instance", v.Instance, auth.ViolationInvalidFormat)
	case !validFamily(v.Family):
		return fieldError("key.family", v.Family, auth.ViolationInvalidValue)
	case !validPolicy(v.Policy) && v.Policy != "aggregate":
		return fieldError("key.policy", v.Policy, auth.ViolationInvalidValue)
	}
	return nil
}

const maxReason = 256

func validReason(v string) bool {
	return v != "" && utf8.ValidString(v) && utf8.RuneCountInString(v) <= maxReason &&
		strings.IndexFunc(v, unicode.IsControl) < 0
}

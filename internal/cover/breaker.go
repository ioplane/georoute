package cover

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/manifest"
)

const (
	// BreakerTargetFRR keys the FRR and nftables target slice.
	BreakerTargetFRR = "frr"
	// BreakerTargetGoBGPFeed keys the GoBGP JSON feed target slice.
	BreakerTargetGoBGPFeed = "gobgp-feed"
	// BreakerTargetFile keys the plain CIDR file target slice.
	BreakerTargetFile = "file"
	// BreakerTargetIOSXE keys the Cisco IOS XE target slice.
	BreakerTargetIOSXE = "iosxe"
	// BreakerTargetOcserv keys the ocserv route list target slice.
	BreakerTargetOcserv = "ocserv"

	// BreakerPolicyAggregate keys the union of all routable policies.
	BreakerPolicyAggregate = "aggregate"
	// BreakerPolicy201 keys the ISP and mobile policy cover.
	BreakerPolicy201 = "201"
	// BreakerPolicy202 keys the cloud and hosting policy cover.
	BreakerPolicy202 = "202"
	// BreakerPolicy203 keys the CDN policy cover.
	BreakerPolicy203 = "203"

	// DefaultBreakerInstance names the only instance of a target on a host.
	DefaultBreakerInstance = "default"
	// BreakerBaselineSchemaVersion is the only accepted baseline schema version.
	BreakerBaselineSchemaVersion = 1
	// MaxBreakerBaselineBytes bounds the encoded baseline accepted by ParseBaseline.
	MaxBreakerBaselineBytes = 32 << 20

	breakerKeyDomain          = "georoute-circuit-breaker-v1"
	breakerForeignCountry     = "OT"
	breakerUnallocatedCountry = "ZZ"
)

var (
	// ErrInvalidBreakerKey reports a state key outside the closed key vocabulary.
	ErrInvalidBreakerKey = errors.New("invalid circuit breaker key")
	// ErrInvalidBreakerThresholds reports a missing or out-of-range threshold.
	ErrInvalidBreakerThresholds = errors.New("invalid circuit breaker thresholds")
	// ErrBreakerCorruptBaseline reports a baseline that fails an integrity check.
	ErrBreakerCorruptBaseline = errors.New("corrupt circuit breaker baseline")
	// ErrBreakerKeyMismatch reports a baseline that belongs to another state key.
	ErrBreakerKeyMismatch = errors.New("circuit breaker baseline key mismatch")
	// ErrBreakerFamilyMismatch reports a prefix or baseline of the wrong address family.
	ErrBreakerFamilyMismatch = errors.New("circuit breaker address family mismatch")

	cyclePattern           = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	breakerCountryPattern  = regexp.MustCompile(`^[A-Z]{2}$`)
	breakerInstancePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// BreakerMode selects the behavior for a key without a baseline.
type BreakerMode string

const (
	// BreakerColdStartSeed allows the first candidate and lets it become the baseline.
	BreakerColdStartSeed BreakerMode = "seed"
	// BreakerColdStartFail trips when no baseline exists.
	BreakerColdStartFail BreakerMode = "fail"
)

// BreakerReason is a closed, low-cardinality trip cause used as a metric label.
type BreakerReason string

const (
	// ReasonNone reports that no guard tripped.
	ReasonNone BreakerReason = "none"
	// ReasonColdStart reports a missing baseline under BreakerColdStartFail.
	ReasonColdStart BreakerReason = "cold_start"
	// ReasonEmptyNext reports an empty candidate cover.
	ReasonEmptyNext BreakerReason = "empty_next"
	// ReasonDropRatioExceeded reports a removed share above MaxDropRatio.
	ReasonDropRatioExceeded BreakerReason = "drop_ratio_exceeded"
	// ReasonChurnRatioExceeded reports a changed share above MaxChurnRatio.
	ReasonChurnRatioExceeded BreakerReason = "churn_ratio_exceeded"
	// ReasonStaleBaseline reports a baseline that is too old or dated in the future.
	ReasonStaleBaseline BreakerReason = "stale_baseline"
	// ReasonCorruptBaseline reports a baseline that failed integrity or key checks.
	ReasonCorruptBaseline BreakerReason = "corrupt_baseline"
	// ReasonFamilyMismatch reports a candidate or baseline of the wrong address family.
	ReasonFamilyMismatch BreakerReason = "family_mismatch"
)

// BreakerKey isolates one baseline per country, target, instance, family, and policy.
type BreakerKey struct {
	Country  string
	Target   string
	Instance string
	Family   string
	Policy   string
}

// Validate rejects every key component outside the closed vocabulary.
// It never normalizes: the country must already be uppercase and the instance non-empty.
func (k BreakerKey) Validate() error {
	if !breakerCountryPattern.MatchString(k.Country) ||
		k.Country == breakerForeignCountry || k.Country == breakerUnallocatedCountry {
		return fmt.Errorf("%w: country %q", ErrInvalidBreakerKey, k.Country)
	}
	switch k.Target {
	case BreakerTargetFRR, BreakerTargetGoBGPFeed, BreakerTargetFile, BreakerTargetIOSXE, BreakerTargetOcserv:
	default:
		return fmt.Errorf("%w: target %q", ErrInvalidBreakerKey, k.Target)
	}
	if !breakerInstancePattern.MatchString(k.Instance) {
		return fmt.Errorf("%w: instance %q", ErrInvalidBreakerKey, k.Instance)
	}
	switch k.Family {
	case FamilyIPv4, FamilyIPv6:
	default:
		return fmt.Errorf("%w: family %q", ErrInvalidBreakerKey, k.Family)
	}
	switch k.Policy {
	case BreakerPolicyAggregate, BreakerPolicy201, BreakerPolicy202, BreakerPolicy203:
	default:
		return fmt.Errorf("%w: policy %q", ErrInvalidBreakerKey, k.Policy)
	}

	return nil
}

// CanonicalString returns the versioned tuple string that identifies a valid key.
// No component can contain the "/" separator, so distinct keys never collide.
func (k BreakerKey) CanonicalString() (string, error) {
	if err := k.Validate(); err != nil {
		return "", err
	}

	return strings.Join([]string{breakerKeyDomain, k.Country, k.Target, k.Instance, k.Family, k.Policy}, "/"), nil
}

// FileName returns the baseline file name derived from the SHA-256 of CanonicalString.
func (k BreakerKey) FileName() (string, error) {
	canonical, err := k.CanonicalString()
	if err != nil {
		return "", err
	}

	return "breaker-" + sha256HexString(canonical) + ".json", nil
}

// BreakerThresholds binds the evaluated key to its exact rational limits.
type BreakerThresholds struct {
	// MaxDropRatio is the inclusive limit for |A \ B| / |A| within [0, 1]. It is required.
	MaxDropRatio *big.Rat
	// MaxChurnRatio is the inclusive limit for (|A \ B| + |B \ A|) / |A|. Nil disables the guard.
	MaxChurnRatio *big.Rat
	// ColdStart selects the behavior when no baseline exists. It is required.
	ColdStart BreakerMode
	// Key identifies the evaluated slice and fixes its address family.
	Key BreakerKey
	// MaxBaselineAge is the inclusive baseline age limit. Zero disables the guard.
	MaxBaselineAge time.Duration
	// Override allows a tripped candidate but keeps the trip reason in the decision.
	Override bool
}

// Validate rejects thresholds that would silently disable or invert a guard.
func (c BreakerThresholds) Validate() error {
	if err := c.Key.Validate(); err != nil {
		return err
	}

	return c.ValidateLimits()
}

// ValidateLimits checks the breaker settings independently of the publication key.
func (c BreakerThresholds) ValidateLimits() error {
	if c.MaxDropRatio == nil {
		return fmt.Errorf("%w: max drop ratio is required", ErrInvalidBreakerThresholds)
	}
	if c.MaxDropRatio.Sign() < 0 || c.MaxDropRatio.Num().Cmp(c.MaxDropRatio.Denom()) > 0 {
		return fmt.Errorf("%w: max drop ratio %s is outside [0, 1]", ErrInvalidBreakerThresholds, c.MaxDropRatio)
	}
	if c.MaxChurnRatio != nil && c.MaxChurnRatio.Sign() < 0 {
		return fmt.Errorf("%w: max churn ratio %s is negative", ErrInvalidBreakerThresholds, c.MaxChurnRatio)
	}
	if c.MaxBaselineAge < 0 {
		return fmt.Errorf("%w: max baseline age %s is negative", ErrInvalidBreakerThresholds, c.MaxBaselineAge)
	}
	switch c.ColdStart {
	case BreakerColdStartSeed, BreakerColdStartFail:
		return nil
	default:
		return fmt.Errorf("%w: cold start mode %q", ErrInvalidBreakerThresholds, c.ColdStart)
	}
}

func (c BreakerThresholds) isStale(recordedAt, now time.Time) bool {
	if c.MaxBaselineAge <= 0 {
		return false
	}
	if now.Before(recordedAt) {
		return true
	}

	return now.After(recordedAt.Add(c.MaxBaselineAge))
}

func (c BreakerThresholds) tripReason(prev *BreakerBaseline, d BreakerDecision, now time.Time) BreakerReason {
	switch {
	case d.Changes.NextAddrCount.Sign() == 0:
		return ReasonEmptyNext
	case prev == nil && c.ColdStart == BreakerColdStartFail:
		return ReasonColdStart
	case prev == nil:
		return ReasonNone
	case c.isStale(prev.RecordedAt, now):
		return ReasonStaleBaseline
	case d.Changes.DropRatio.Cmp(c.MaxDropRatio) > 0:
		return ReasonDropRatioExceeded
	case c.MaxChurnRatio != nil && d.ChurnRatio.Cmp(c.MaxChurnRatio) > 0:
		return ReasonChurnRatioExceeded
	default:
		return ReasonNone
	}
}

// BreakerBaseline is the last non-empty cover committed to a target for one key.
type BreakerBaseline struct {
	RecordedAt    time.Time
	AddrCount     *big.Int
	Key           BreakerKey
	CycleID       string `json:"cycle_id,omitempty"`
	CoverSHA256   string
	Prefixes      []netip.Prefix
	SchemaVersion int
}

type breakerBaselineWire struct {
	CycleID       string         `json:"cycle_id,omitempty"`
	Country       string         `json:"country"`
	Target        string         `json:"target"`
	Instance      string         `json:"instance"`
	Family        string         `json:"family"`
	Policy        string         `json:"policy"`
	RecordedAt    string         `json:"recorded_at"`
	AddrCount     string         `json:"addr_count"`
	CoverSHA256   string         `json:"cover_sha256"`
	Prefixes      []netip.Prefix `json:"prefixes"`
	SchemaVersion int            `json:"schema_version"`
}

// NewBreakerBaseline builds a baseline from a committed cover. It aggregates prefixes,
// truncates recordedAt to whole UTC seconds, and rejects an empty cover.
func NewBreakerBaseline(key BreakerKey, prefixes []netip.Prefix, recordedAt time.Time) (*BreakerBaseline, error) {
	return NewBreakerBaselineWithCycle(key, prefixes, recordedAt, "")
}

// NewBreakerBaselineWithCycle binds a committed cover to its publication cycle.
func NewBreakerBaselineWithCycle(
	key BreakerKey, prefixes []netip.Prefix, recordedAt time.Time, cycle string,
) (*BreakerBaseline, error) {
	if err := key.Validate(); err != nil {
		return nil, err
	}
	minimal, err := canonicalBreakerCover(prefixes, key.Family)
	if err != nil {
		return nil, err
	}
	if len(minimal) == 0 {
		return nil, ErrEmptyCover
	}
	b := &BreakerBaseline{
		CycleID:       cycle,
		RecordedAt:    recordedAt.UTC().Truncate(time.Second),
		AddrCount:     addressCount(minimal),
		Key:           key,
		CoverSHA256:   sha256HexString(RenderLines(minimal)),
		Prefixes:      minimal,
		SchemaVersion: BreakerBaselineSchemaVersion,
	}
	if err = b.Validate(); err != nil {
		return nil, err
	}
	if _, err = b.encode(); err != nil {
		return nil, err
	}

	return b, nil
}

// Validate checks the schema, key, timestamp, minimal cover, address count, and digest.
func (b *BreakerBaseline) Validate() error {
	if b.CycleID != "" && !cyclePattern.MatchString(b.CycleID) {
		return fmt.Errorf("%w: cycle_id", ErrBreakerCorruptBaseline)
	}
	if b.SchemaVersion != BreakerBaselineSchemaVersion {
		return fmt.Errorf("%w: schema_version %d", ErrBreakerCorruptBaseline, b.SchemaVersion)
	}
	if err := b.Key.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrBreakerCorruptBaseline, err)
	}
	if err := validateBreakerTime(b.RecordedAt); err != nil {
		return err
	}
	if err := verifyBreakerFamily(b.Prefixes, b.Key.Family); err != nil {
		return fmt.Errorf("%w: %w", ErrBreakerCorruptBaseline, err)
	}
	if err := VerifyMinimalCover(b.Prefixes, nil); err != nil {
		return fmt.Errorf("%w: %w", ErrBreakerCorruptBaseline, err)
	}
	if b.AddrCount == nil || b.AddrCount.Cmp(addressCount(b.Prefixes)) != 0 {
		return fmt.Errorf("%w: addr_count does not match prefixes", ErrBreakerCorruptBaseline)
	}
	if b.CoverSHA256 != sha256HexString(RenderLines(b.Prefixes)) {
		return fmt.Errorf("%w: cover_sha256 does not match prefixes", ErrBreakerCorruptBaseline)
	}

	return nil
}

// MarshalCanonical validates the baseline and renders it as RFC 8785 JCS canonical JSON.
func (b *BreakerBaseline) MarshalCanonical() ([]byte, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}

	return b.encode()
}

func (b *BreakerBaseline) encode() ([]byte, error) {
	return b.encodeBounded(MaxBreakerBaselineBytes)
}

func (b *BreakerBaseline) encodeBounded(maxBytes int) ([]byte, error) {
	raw, err := json.Marshal(breakerBaselineWire{
		CycleID:       b.CycleID,
		Country:       b.Key.Country,
		Target:        b.Key.Target,
		Instance:      b.Key.Instance,
		Family:        b.Key.Family,
		Policy:        b.Key.Policy,
		RecordedAt:    b.RecordedAt.UTC().Format(time.RFC3339),
		AddrCount:     b.AddrCount.String(),
		CoverSHA256:   b.CoverSHA256,
		Prefixes:      b.Prefixes,
		SchemaVersion: b.SchemaVersion,
	})
	if err != nil {
		return nil, fmt.Errorf("encode breaker baseline: %w", err)
	}
	data, err := manifest.Canonical(raw)
	if err != nil {
		return nil, fmt.Errorf("canonical breaker baseline: %w", err)
	}
	if maxBytes <= 0 || len(data) > maxBytes {
		return nil, fmt.Errorf("%w: size %d bytes exceeds limit %d", ErrBreakerCorruptBaseline, len(data), maxBytes)
	}

	return data, nil
}

// ParseBaseline decodes a stored baseline and proves that it is intact and belongs to
// expectedKey. It accepts only the exact bytes that MarshalCanonical produces, so unknown
// fields, duplicate names, alternative spellings, and trailing bytes fail closed.
func ParseBaseline(raw []byte, expectedKey BreakerKey) (*BreakerBaseline, error) {
	if err := expectedKey.Validate(); err != nil {
		return nil, err
	}
	wire, err := decodeBreakerWire(raw)
	if err != nil {
		return nil, err
	}
	recordedAt, err := time.Parse(time.RFC3339, wire.RecordedAt)
	if err != nil {
		return nil, fmt.Errorf("%w: recorded_at: %w", ErrBreakerCorruptBaseline, err)
	}
	b := &BreakerBaseline{
		CycleID:    wire.CycleID,
		RecordedAt: recordedAt.UTC(),
		AddrCount:  addressCount(wire.Prefixes),
		Key: BreakerKey{
			Country:  wire.Country,
			Target:   wire.Target,
			Instance: wire.Instance,
			Family:   wire.Family,
			Policy:   wire.Policy,
		},
		CoverSHA256:   wire.CoverSHA256,
		Prefixes:      wire.Prefixes,
		SchemaVersion: wire.SchemaVersion,
	}
	if err = matchBreakerKey(b.Key, expectedKey); err != nil {
		return nil, err
	}
	if err = b.Validate(); err != nil {
		return nil, err
	}
	if wire.AddrCount != b.AddrCount.String() {
		return nil, fmt.Errorf("%w: addr_count does not match prefixes", ErrBreakerCorruptBaseline)
	}
	encoded, err := b.encode()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(encoded, raw) {
		return nil, fmt.Errorf("%w: noncanonical encoding", ErrBreakerCorruptBaseline)
	}

	return b, nil
}

func decodeBreakerWire(raw []byte) (breakerBaselineWire, error) {
	var wire breakerBaselineWire
	if len(raw) == 0 || len(raw) > MaxBreakerBaselineBytes {
		return wire, fmt.Errorf("%w: size %d bytes", ErrBreakerCorruptBaseline, len(raw))
	}
	canonical, err := manifest.Canonical(raw)
	if err != nil {
		return wire, fmt.Errorf("%w: %w", ErrBreakerCorruptBaseline, err)
	}
	if err = json.Unmarshal(canonical, &wire); err != nil {
		return wire, fmt.Errorf("%w: %w", ErrBreakerCorruptBaseline, err)
	}

	return wire, nil
}

// BreakerDecision reports the exact measurements and the verdict for one key.
// The zero value is not allowed, so a dropped error cannot open the breaker.
type BreakerDecision struct {
	// ChurnRatio is (|A \ B| + |B \ A|) / |A|. It is zero when ColdStart is true.
	ChurnRatio *big.Rat
	// Key identifies the evaluated slice.
	Key BreakerKey
	// TripReason names the first tripped guard, even when Overridden is true.
	TripReason BreakerReason
	// Cover is the canonical minimal cover of the candidate.
	Cover []netip.Prefix
	// Changes holds the exact set difference between the baseline and the candidate.
	Changes Changes
	// Allowed reports whether the caller may commit Cover to the target.
	Allowed bool
	// Overridden reports that a guard tripped and the operator override allowed the commit.
	Overridden bool
	// ColdStart reports that no baseline existed.
	ColdStart bool
}

// EvaluateBreaker compares the candidate next with the committed baseline prev for cfg.Key.
//
// Guards run in a fixed order: empty candidate, cold start, baseline age, drop ratio, churn
// ratio. The first tripped guard sets TripReason. Override allows the commit but preserves
// TripReason. Limits are inclusive, and every comparison uses exact rational arithmetic.
//
// An error means that no verdict exists: the thresholds, the candidate, or the baseline are
// invalid. The decision is then never Allowed, Override has no effect, and TripReason equals
// BreakerReasonForError of the error.
func EvaluateBreaker(
	prev *BreakerBaseline,
	next []netip.Prefix,
	now time.Time,
	cfg BreakerThresholds,
) (BreakerDecision, error) {
	if err := cfg.Validate(); err != nil {
		return rejectBreaker(cfg.Key, err)
	}
	candidate, err := canonicalBreakerCover(next, cfg.Key.Family)
	if err != nil {
		return rejectBreaker(cfg.Key, err)
	}
	base, err := committedPrefixes(prev, cfg.Key)
	if err != nil {
		return rejectBreaker(cfg.Key, err)
	}
	changes, err := Diff(base, candidate)
	if err != nil {
		return rejectBreaker(cfg.Key, err)
	}

	return cfg.decide(prev, candidate, changes, now), nil
}

func (c BreakerThresholds) decide(
	prev *BreakerBaseline,
	candidate []netip.Prefix,
	changes Changes,
	now time.Time,
) BreakerDecision {
	d := BreakerDecision{
		ChurnRatio: churnRatio(changes),
		Key:        c.Key,
		Cover:      candidate,
		Changes:    changes,
		ColdStart:  prev == nil,
	}
	d.TripReason = c.tripReason(prev, d, now)
	tripped := d.TripReason != ReasonNone
	d.Overridden = tripped && c.Override
	d.Allowed = !tripped || d.Overridden

	return d
}

// BreakerReasonForError maps an EvaluateBreaker or ParseBaseline error to a metric reason.
// It returns ReasonNone for configuration and prefix syntax errors, which are not trips.
func BreakerReasonForError(err error) BreakerReason {
	switch {
	case errors.Is(err, ErrBreakerFamilyMismatch):
		return ReasonFamilyMismatch
	case errors.Is(err, ErrBreakerCorruptBaseline), errors.Is(err, ErrBreakerKeyMismatch):
		return ReasonCorruptBaseline
	default:
		return ReasonNone
	}
}

func rejectBreaker(key BreakerKey, err error) (BreakerDecision, error) {
	return BreakerDecision{Key: key, TripReason: BreakerReasonForError(err)}, err
}

// committedPrefixes returns the verified baseline cover, or nil when no baseline exists.
func committedPrefixes(prev *BreakerBaseline, key BreakerKey) ([]netip.Prefix, error) {
	if prev == nil {
		return nil, nil
	}
	if err := matchBreakerKey(prev.Key, key); err != nil {
		return nil, err
	}
	if err := prev.Validate(); err != nil {
		return nil, err
	}

	return prev.Prefixes, nil
}

func churnRatio(changes Changes) *big.Rat {
	ratio := new(big.Rat)
	if changes.PrevAddrCount.Sign() == 0 {
		return ratio
	}
	moved := new(big.Int).Add(changes.RemovedAddrCount, changes.AddedAddrCount)

	return ratio.SetFrac(moved, changes.PrevAddrCount)
}

func matchBreakerKey(got, want BreakerKey) error {
	if got == want {
		return nil
	}
	if got.Family != want.Family {
		return fmt.Errorf("%w: baseline family %q, want %q", ErrBreakerFamilyMismatch, got.Family, want.Family)
	}

	return fmt.Errorf("%w: got %q, want %q", ErrBreakerKeyMismatch, got, want)
}

// canonicalBreakerCover returns the minimal cover of single-family prefixes. It checks for
// a default route again after aggregation, because two /1 siblings merge into /0.
func canonicalBreakerCover(prefixes []netip.Prefix, family string) ([]netip.Prefix, error) {
	if err := verifyBreakerFamily(prefixes, family); err != nil {
		return nil, err
	}
	minimal, err := CanonicalInput(prefixes)
	if err != nil {
		return nil, err
	}
	if err = RejectZeroLength(minimal, "aggregated circuit breaker cover"); err != nil {
		return nil, err
	}

	return minimal, nil
}

func verifyBreakerFamily(prefixes []netip.Prefix, family string) error {
	if err := RejectZeroLength(prefixes, "circuit breaker cover"); err != nil {
		return err
	}
	wantV4 := family == FamilyIPv4
	for _, p := range prefixes {
		if p.Addr().Is4() != wantV4 {
			return fmt.Errorf("%w: prefix %s is not %s", ErrBreakerFamilyMismatch, p, family)
		}
	}

	return nil
}

// validateBreakerTime accepts only instants that survive an RFC 3339 round trip, which
// excludes fractional seconds and years that need more than four digits.
func validateBreakerTime(recordedAt time.Time) error {
	if recordedAt.IsZero() {
		return fmt.Errorf("%w: recorded_at is zero", ErrBreakerCorruptBaseline)
	}
	parsed, err := time.Parse(time.RFC3339, recordedAt.UTC().Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("%w: recorded_at: %w", ErrBreakerCorruptBaseline, err)
	}
	if !parsed.Equal(recordedAt) {
		return fmt.Errorf("%w: recorded_at has a fractional second", ErrBreakerCorruptBaseline)
	}

	return nil
}

func sha256HexString(s string) string {
	sum := sha256.Sum256([]byte(s))

	return hex.EncodeToString(sum[:])
}

package cover

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func breakerTestNow() time.Time {
	return time.Date(2026, time.December, 27, 12, 0, 0, 0, time.UTC)
}

func breakerTestKey(family, policy string) BreakerKey {
	return BreakerKey{
		Country:  "UZ",
		Target:   BreakerTargetFRR,
		Instance: DefaultBreakerInstance,
		Family:   family,
		Policy:   policy,
	}
}

func breakerTestLimits(key BreakerKey) BreakerThresholds {
	return BreakerThresholds{MaxDropRatio: big.NewRat(1, 10), ColdStart: BreakerColdStartFail, Key: key}
}

func breakerTestPrefixes(raw ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}

	return out
}

func committedBaseline(t *testing.T, key BreakerKey, age time.Duration, raw ...string) *BreakerBaseline {
	t.Helper()
	b, err := NewBreakerBaseline(key, breakerTestPrefixes(raw...), breakerTestNow().Add(-age))
	if err != nil {
		t.Fatalf("NewBreakerBaseline(%v) failed: %v", raw, err)
	}

	return b
}

func mustEvaluate(
	t *testing.T,
	prev *BreakerBaseline,
	next []netip.Prefix,
	cfg BreakerThresholds,
) BreakerDecision {
	t.Helper()
	d, err := EvaluateBreaker(prev, next, breakerTestNow(), cfg)
	if err != nil {
		t.Fatalf("EvaluateBreaker failed: %v", err)
	}

	return d
}

// requireVerdict checks the verdict without an override, then proves that an override
// allows the same candidate without hiding the trip reason or the measurements.
func requireVerdict(
	t *testing.T,
	prev *BreakerBaseline,
	next []netip.Prefix,
	cfg BreakerThresholds,
	want BreakerReason,
) BreakerDecision {
	t.Helper()
	cfg.Override = false
	d := mustEvaluate(t, prev, next, cfg)
	if d.TripReason != want || d.Allowed != (want == ReasonNone) || d.Overridden {
		t.Fatalf("verdict: reason=%s allowed=%t overridden=%t, want reason %s",
			d.TripReason, d.Allowed, d.Overridden, want)
	}

	cfg.Override = true
	o := mustEvaluate(t, prev, next, cfg)
	if o.TripReason != want || !o.Allowed || o.Overridden != (want != ReasonNone) {
		t.Fatalf("override: reason=%s allowed=%t overridden=%t, want reason %s",
			o.TripReason, o.Allowed, o.Overridden, want)
	}
	if o.ChurnRatio.Cmp(d.ChurnRatio) != 0 || o.Changes.DropRatio.Cmp(d.Changes.DropRatio) != 0 {
		t.Fatal("override changed the measured ratios")
	}

	return d
}

func TestBreakerKeyDerivation(t *testing.T) {
	t.Parallel()
	const want = "georoute-circuit-breaker-v1/UZ/frr/default/ipv4/aggregate"
	key := breakerTestKey(FamilyIPv4, BreakerPolicyAggregate)
	canonical, err := key.CanonicalString()
	if err != nil || canonical != want {
		t.Fatalf("CanonicalString = %q, err=%v, want %q", canonical, err, want)
	}
	sum := sha256.Sum256([]byte(want))
	name, err := key.FileName()
	if err != nil || name != "breaker-"+hex.EncodeToString(sum[:])+".json" {
		t.Fatalf("FileName = %q, err=%v", name, err)
	}

	seen := make(map[string]BreakerKey)
	for _, target := range []string{"frr", "gobgp-feed", "file", "iosxe", "ocserv"} {
		for _, family := range []string{"ipv4", "ipv6"} {
			for _, policy := range []string{"aggregate", "201", "202", "203"} {
				k := BreakerKey{Country: "KZ", Target: target, Instance: "edge-2", Family: family, Policy: policy}
				file, nameErr := k.FileName()
				if nameErr != nil {
					t.Fatalf("FileName(%q) failed: %v", k, nameErr)
				}
				if other, dup := seen[file]; dup {
					t.Fatalf("keys %q and %q share %s", k, other, file)
				}
				seen[file] = k
			}
		}
	}
}

func TestBreakerKeyValidateRejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		tune func(*BreakerKey)
		name string
	}{
		{name: "lowercase country", tune: func(k *BreakerKey) { k.Country = "uz" }},
		{name: "empty country", tune: func(k *BreakerKey) { k.Country = "" }},
		{name: "long country", tune: func(k *BreakerKey) { k.Country = "UZB" }},
		{name: "synthetic country", tune: func(k *BreakerKey) { k.Country = "OT" }},
		{name: "unallocated country", tune: func(k *BreakerKey) { k.Country = "ZZ" }},
		{name: "unknown target", tune: func(k *BreakerKey) { k.Target = "bird" }},
		{name: "empty instance", tune: func(k *BreakerKey) { k.Instance = "" }},
		{name: "path instance", tune: func(k *BreakerKey) { k.Instance = "../edge" }},
		{name: "newline instance", tune: func(k *BreakerKey) { k.Instance = "edge\n" }},
		{name: "trailing hyphen instance", tune: func(k *BreakerKey) { k.Instance = "edge-" }},
		{name: "long instance", tune: func(k *BreakerKey) { k.Instance = strings.Repeat("a", 64) }},
		{name: "family all", tune: func(k *BreakerKey) { k.Family = FamilyAll }},
		{name: "blocked policy", tune: func(k *BreakerKey) { k.Policy = "block" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			key := breakerTestKey(FamilyIPv4, BreakerPolicyAggregate)
			tt.tune(&key)
			if err := key.Validate(); !errors.Is(err, ErrInvalidBreakerKey) {
				t.Fatalf("Validate(%q) = %v, want ErrInvalidBreakerKey", key, err)
			}
			if name, err := key.FileName(); name != "" || err == nil {
				t.Fatalf("FileName(%q) = %q, err=%v", key, name, err)
			}
		})
	}
}

func TestEvaluateBreakerVerdicts(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	tests := []struct {
		tune   func(*BreakerThresholds)
		name   string
		family string
		want   BreakerReason
		prev   []string
		next   []string
		age    time.Duration
	}{
		{
			name: "unchanged cover", family: FamilyIPv4, want: ReasonNone,
			prev: []string{"192.0.2.0/24"}, next: []string{"192.0.2.0/24"},
		},
		{
			name: "repartitioned cover", family: FamilyIPv4, want: ReasonNone,
			prev: []string{"192.0.2.0/24"}, next: []string{"192.0.2.128/25", "192.0.2.0/25"},
		},
		{
			name: "disjoint substitution at equal cardinality", family: FamilyIPv4, want: ReasonDropRatioExceeded,
			prev: []string{"192.0.2.0/24"}, next: []string{"198.51.100.0/24"},
		},
		{
			name: "single family ipv6 wipeout", family: FamilyIPv6, want: ReasonEmptyNext,
			prev: []string{"2001:db8::/32"},
		},
		{
			name: "empty candidate wins over stale baseline", family: FamilyIPv4, want: ReasonEmptyNext,
			prev: []string{"192.0.2.0/24"}, age: 2 * day,
			tune: func(c *BreakerThresholds) { c.MaxBaselineAge = day },
		},
		{
			name: "empty candidate wins over seed", family: FamilyIPv4, want: ReasonEmptyNext,
			tune: func(c *BreakerThresholds) { c.ColdStart = BreakerColdStartSeed },
		},
		{
			name: "cold start fail", family: FamilyIPv4, want: ReasonColdStart,
			next: []string{"192.0.2.0/24"},
		},
		{
			name: "cold start seed", family: FamilyIPv4, want: ReasonNone,
			next: []string{"192.0.2.0/24"},
			tune: func(c *BreakerThresholds) { c.ColdStart = BreakerColdStartSeed },
		},
		{
			name: "stale wins over drop", family: FamilyIPv4, want: ReasonStaleBaseline,
			prev: []string{"192.0.2.0/24"}, next: []string{"198.51.100.0/24"}, age: day + time.Second,
			tune: func(c *BreakerThresholds) { c.MaxBaselineAge = day },
		},
		{
			name: "age limit is inclusive", family: FamilyIPv4, want: ReasonNone,
			prev: []string{"192.0.2.0/24"}, next: []string{"192.0.2.0/24"}, age: day,
			tune: func(c *BreakerThresholds) { c.MaxBaselineAge = day },
		},
		{
			name: "baseline from the future", family: FamilyIPv4, want: ReasonStaleBaseline,
			prev: []string{"192.0.2.0/24"}, next: []string{"192.0.2.0/24"}, age: -time.Second,
			tune: func(c *BreakerThresholds) { c.MaxBaselineAge = day },
		},
		{
			name: "zero age limit disables the guard", family: FamilyIPv4, want: ReasonNone,
			prev: []string{"192.0.2.0/24"}, next: []string{"192.0.2.0/24"}, age: 1000 * day,
		},
		{
			name: "growth without churn limit", family: FamilyIPv4, want: ReasonNone,
			prev: []string{"192.0.2.0/25"}, next: []string{"192.0.2.0/24"},
		},
		{
			name: "churn limit is inclusive", family: FamilyIPv4, want: ReasonNone,
			prev: []string{"192.0.2.0/25"}, next: []string{"192.0.2.0/24"},
			tune: func(c *BreakerThresholds) { c.MaxChurnRatio = big.NewRat(1, 1) },
		},
		{
			name: "growth above churn limit", family: FamilyIPv4, want: ReasonChurnRatioExceeded,
			prev: []string{"192.0.2.0/25"}, next: []string{"192.0.2.0/24"},
			tune: func(c *BreakerThresholds) { c.MaxChurnRatio = big.NewRat(127, 128) },
		},
		{
			name: "drop wins over churn", family: FamilyIPv4, want: ReasonDropRatioExceeded,
			prev: []string{"192.0.2.0/24"}, next: []string{"203.0.113.0/24"},
			tune: func(c *BreakerThresholds) { c.MaxChurnRatio = new(big.Rat) },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			key := breakerTestKey(tt.family, BreakerPolicyAggregate)
			cfg := breakerTestLimits(key)
			if tt.tune != nil {
				tt.tune(&cfg)
			}
			var prev *BreakerBaseline
			if len(tt.prev) > 0 {
				prev = committedBaseline(t, key, tt.age, tt.prev...)
			}
			d := requireVerdict(t, prev, breakerTestPrefixes(tt.next...), cfg, tt.want)
			if d.ColdStart != (prev == nil) || d.Key != key {
				t.Fatalf("decision metadata: cold_start=%t key=%q", d.ColdStart, d.Key)
			}
		})
	}
}

func TestEvaluateBreakerDisjointSubstitutionMeasurements(t *testing.T) {
	t.Parallel()
	key := breakerTestKey(FamilyIPv4, BreakerPolicyAggregate)
	prev := committedBaseline(t, key, 0, "192.0.2.0/24")
	d := requireVerdict(t, prev, breakerTestPrefixes("198.51.100.0/24"), breakerTestLimits(key), ReasonDropRatioExceeded)
	if d.Changes.PrevAddrCount.Int64() != 256 || d.Changes.NextAddrCount.Int64() != 256 {
		t.Fatalf("cardinality: prev=%s next=%s, want 256 each", d.Changes.PrevAddrCount, d.Changes.NextAddrCount)
	}
	if d.Changes.DropRatio.Cmp(big.NewRat(1, 1)) != 0 || d.ChurnRatio.Cmp(big.NewRat(2, 1)) != 0 {
		t.Fatalf("ratios: drop=%s churn=%s, want 1/1 and 2/1", d.Changes.DropRatio, d.ChurnRatio)
	}
}

func TestEvaluateBreakerIsolatesFamilies(t *testing.T) {
	t.Parallel()
	v4 := breakerTestKey(FamilyIPv4, BreakerPolicyAggregate)
	v6 := breakerTestKey(FamilyIPv6, BreakerPolicyAggregate)
	prevV4 := committedBaseline(t, v4, 0, "192.0.2.0/24")
	prevV6 := committedBaseline(t, v6, 0, "2001:db8::/32")

	requireVerdict(t, prevV4, breakerTestPrefixes("192.0.2.0/24"), breakerTestLimits(v4), ReasonNone)
	d := requireVerdict(t, prevV6, nil, breakerTestLimits(v6), ReasonEmptyNext)
	if d.Changes.DropRatio.Cmp(big.NewRat(1, 1)) != 0 {
		t.Fatalf("ipv6 wipeout drop ratio = %s, want 1/1", d.Changes.DropRatio)
	}
	requireVerdict(t, prevV6, breakerTestPrefixes("2001:db8::/48"), breakerTestLimits(v6), ReasonDropRatioExceeded)
}

func TestEvaluateBreakerDetectsPolicyMigration(t *testing.T) {
	t.Parallel()
	aggregate := breakerTestKey(FamilyIPv4, BreakerPolicyAggregate)
	isp := breakerTestKey(FamilyIPv4, BreakerPolicy201)
	cloud := breakerTestKey(FamilyIPv4, BreakerPolicy202)
	union := breakerTestPrefixes("192.0.2.0/24", "198.51.100.0/24")
	prevUnion := committedBaseline(t, aggregate, 0, "192.0.2.0/24", "198.51.100.0/24")
	prevISP := committedBaseline(t, isp, 0, "192.0.2.0/24")
	prevCloud := committedBaseline(t, cloud, 0, "198.51.100.0/24")

	requireVerdict(t, prevUnion, union, breakerTestLimits(aggregate), ReasonNone)
	requireVerdict(t, prevISP, nil, breakerTestLimits(isp), ReasonEmptyNext)
	requireVerdict(t, prevISP, breakerTestPrefixes("192.0.2.0/25"), breakerTestLimits(isp), ReasonDropRatioExceeded)
	requireVerdict(t, prevCloud, union, breakerTestLimits(cloud), ReasonNone)
}

func TestEvaluateBreakerExactRationalBoundary(t *testing.T) {
	t.Parallel()
	inverse := func(bits uint) *big.Rat {
		return new(big.Rat).SetFrac(big.NewInt(1), new(big.Int).Lsh(big.NewInt(1), bits))
	}
	oneAddress := inverse(96)
	ulp := inverse(128)
	tests := []struct {
		wantDrop *big.Rat
		name     string
		removed  []string
	}{
		{
			name:     "one address of a /32",
			removed:  []string{"2001:db8::/128"},
			wantDrop: oneAddress,
		},
		{
			name:     "half of a /32 plus one address",
			removed:  []string{"2001:db8::/33", "2001:db8:8000::/128"},
			wantDrop: new(big.Rat).Add(big.NewRat(1, 2), oneAddress),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			key := breakerTestKey(FamilyIPv6, BreakerPolicyAggregate)
			prev := committedBaseline(t, key, 0, "2001:db8::/32")
			next, err := SubtractPrefixes(prev.Prefixes, breakerTestPrefixes(tt.removed...))
			if err != nil {
				t.Fatalf("SubtractPrefixes failed: %v", err)
			}

			cfg := breakerTestLimits(key)
			cfg.MaxDropRatio = tt.wantDrop
			d := requireVerdict(t, prev, next, cfg, ReasonNone)
			if d.Changes.DropRatio.Cmp(tt.wantDrop) != 0 {
				t.Fatalf("drop ratio = %s, want %s", d.Changes.DropRatio, tt.wantDrop)
			}
			cfg.MaxDropRatio = new(big.Rat).Sub(tt.wantDrop, ulp)
			requireVerdict(t, prev, next, cfg, ReasonDropRatioExceeded)
		})
	}

	half := big.NewRat(1, 2)
	above := new(big.Rat).Add(half, ulp)
	halfFloat, _ := half.Float64()
	aboveFloat, exact := above.Float64()
	if exact || big.NewFloat(halfFloat).Cmp(big.NewFloat(aboveFloat)) != 0 {
		t.Fatal("binary64 distinguishes 1/2 from 1/2 + 1/2^128, so the case no longer proves exactness")
	}
}

func TestEvaluateBreakerRejectsInvalidInput(t *testing.T) {
	t.Parallel()
	key := breakerTestKey(FamilyIPv4, BreakerPolicyAggregate)
	policyKey := breakerTestKey(FamilyIPv4, BreakerPolicy201)
	v6Key := breakerTestKey(FamilyIPv6, BreakerPolicyAggregate)
	good := breakerTestPrefixes("192.0.2.0/24")
	defaultRoute := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	lowerHalf := netip.PrefixFrom(netip.IPv4Unspecified(), 1)
	upperHalf := netip.PrefixFrom(LastAddr(lowerHalf).Next(), 1)

	badDigest := committedBaseline(t, key, 0, "192.0.2.0/24")
	badDigest.CoverSHA256 = strings.Repeat("0", 64)
	badCount := committedBaseline(t, key, 0, "192.0.2.0/24")
	badCount.AddrCount = big.NewInt(255)
	badCover := committedBaseline(t, key, 0, "192.0.2.0/24")
	badCover.Prefixes = breakerTestPrefixes("192.0.2.0/25", "192.0.2.128/25")

	tests := []struct {
		prev *BreakerBaseline
		tune func(*BreakerThresholds)
		want error
		name string
		code BreakerReason
		next []netip.Prefix
	}{
		{
			name: "candidate of the wrong family", next: breakerTestPrefixes("2001:db8::/32"),
			want: ErrBreakerFamilyMismatch, code: ReasonFamilyMismatch,
		},
		{
			name: "candidate of mixed families", next: breakerTestPrefixes("192.0.2.0/24", "2001:db8::/32"),
			want: ErrBreakerFamilyMismatch, code: ReasonFamilyMismatch,
		},
		{
			name: "baseline of the wrong family", next: good, prev: committedBaseline(t, v6Key, 0, "2001:db8::/32"),
			want: ErrBreakerFamilyMismatch, code: ReasonFamilyMismatch,
		},
		{
			name: "baseline of another policy", next: good, prev: committedBaseline(t, policyKey, 0, "192.0.2.0/24"),
			want: ErrBreakerKeyMismatch, code: ReasonCorruptBaseline,
		},
		{
			name: "baseline digest mismatch", next: good, prev: badDigest,
			want: ErrBreakerCorruptBaseline, code: ReasonCorruptBaseline,
		},
		{
			name: "baseline count mismatch", next: good, prev: badCount,
			want: ErrBreakerCorruptBaseline, code: ReasonCorruptBaseline,
		},
		{
			name: "nonminimal baseline", next: good, prev: badCover,
			want: ErrNonMinimalCover, code: ReasonCorruptBaseline,
		},
		{
			name: "default route", next: []netip.Prefix{defaultRoute},
			want: ErrInvalidPrefix, code: ReasonNone,
		},
		{
			name: "halves that merge into a default route", next: []netip.Prefix{lowerHalf, upperHalf},
			want: ErrInvalidPrefix, code: ReasonNone,
		},
		{
			name: "unmasked candidate", next: breakerTestPrefixes("192.0.2.1/24"),
			want: ErrInvalidPrefix, code: ReasonNone,
		},
		{
			name: "missing drop ratio", next: good,
			tune: func(c *BreakerThresholds) { c.MaxDropRatio = nil },
			want: ErrInvalidBreakerThresholds, code: ReasonNone,
		},
		{
			name: "drop ratio above one", next: good,
			tune: func(c *BreakerThresholds) { c.MaxDropRatio = big.NewRat(11, 10) },
			want: ErrInvalidBreakerThresholds, code: ReasonNone,
		},
		{
			name: "negative drop ratio", next: good,
			tune: func(c *BreakerThresholds) { c.MaxDropRatio = big.NewRat(-1, 10) },
			want: ErrInvalidBreakerThresholds, code: ReasonNone,
		},
		{
			name: "negative churn ratio", next: good,
			tune: func(c *BreakerThresholds) { c.MaxChurnRatio = big.NewRat(-1, 10) },
			want: ErrInvalidBreakerThresholds, code: ReasonNone,
		},
		{
			name: "negative baseline age", next: good,
			tune: func(c *BreakerThresholds) { c.MaxBaselineAge = -time.Second },
			want: ErrInvalidBreakerThresholds, code: ReasonNone,
		},
		{
			name: "missing cold start mode", next: good,
			tune: func(c *BreakerThresholds) { c.ColdStart = "" },
			want: ErrInvalidBreakerThresholds, code: ReasonNone,
		},
		{
			name: "missing key", next: good,
			tune: func(c *BreakerThresholds) { c.Key = BreakerKey{} },
			want: ErrInvalidBreakerKey, code: ReasonNone,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := breakerTestLimits(key)
			cfg.ColdStart = BreakerColdStartSeed
			cfg.Override = true
			if tt.tune != nil {
				tt.tune(&cfg)
			}
			d, err := EvaluateBreaker(tt.prev, tt.next, breakerTestNow(), cfg)
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
			if d.Allowed || d.Overridden || d.TripReason != tt.code {
				t.Fatalf("decision: allowed=%t overridden=%t reason=%s, want reason %s",
					d.Allowed, d.Overridden, d.TripReason, tt.code)
			}
		})
	}
}

// handBuiltBaseline is the expected wire form assembled without the production encoder.
func handBuiltBaseline() string {
	sum := sha256.Sum256([]byte("192.0.2.0/24\n198.51.100.0/24"))

	return `{"addr_count":"512","country":"UZ","cover_sha256":"` + hex.EncodeToString(sum[:]) +
		`","family":"ipv4","instance":"default","policy":"aggregate",` +
		`"prefixes":["192.0.2.0/24","198.51.100.0/24"],` +
		`"recorded_at":"2026-12-27T12:00:00Z","schema_version":1,"target":"frr"}`
}

func TestBreakerBaselineCanonicalForm(t *testing.T) {
	t.Parallel()
	key := breakerTestKey(FamilyIPv4, BreakerPolicyAggregate)
	east := time.FixedZone("east", 5*60*60)
	recordedAt := breakerTestNow().Add(999 * time.Millisecond).In(east)
	unsorted := breakerTestPrefixes("198.51.100.0/24", "192.0.2.128/25", "192.0.2.0/25")
	b, err := NewBreakerBaseline(key, unsorted, recordedAt)
	if err != nil {
		t.Fatalf("NewBreakerBaseline failed: %v", err)
	}
	raw, err := b.MarshalCanonical()
	if err != nil {
		t.Fatalf("MarshalCanonical failed: %v", err)
	}
	if string(raw) != handBuiltBaseline() {
		t.Fatalf("canonical form:\n got %s\nwant %s", raw, handBuiltBaseline())
	}
	parsed, err := ParseBaseline(raw, key)
	if err != nil {
		t.Fatalf("ParseBaseline failed: %v", err)
	}
	if !parsed.RecordedAt.Equal(breakerTestNow()) || parsed.AddrCount.Int64() != 512 ||
		parsed.Key != key || !slices.Equal(parsed.Prefixes, b.Prefixes) {
		t.Fatalf("parsed baseline differs: %+v", parsed)
	}
}

func TestNewBreakerBaselineRejects(t *testing.T) {
	t.Parallel()
	key := breakerTestKey(FamilyIPv4, BreakerPolicyAggregate)
	good := breakerTestPrefixes("192.0.2.0/24")
	if b, err := NewBreakerBaseline(key, nil, breakerTestNow()); b != nil || !errors.Is(err, ErrEmptyCover) {
		t.Fatalf("empty cover: baseline=%v err=%v", b, err)
	}
	if b, err := NewBreakerBaseline(key, good, time.Time{}); b != nil || !errors.Is(err, ErrBreakerCorruptBaseline) {
		t.Fatalf("zero time: baseline=%v err=%v", b, err)
	}
	farFuture := time.Date(10000, time.January, 1, 0, 0, 0, 0, time.UTC)
	if b, err := NewBreakerBaseline(key, good, farFuture); b != nil || !errors.Is(err, ErrBreakerCorruptBaseline) {
		t.Fatalf("five-digit year: baseline=%v err=%v", b, err)
	}
	if b, err := NewBreakerBaseline(BreakerKey{}, good, breakerTestNow()); b != nil ||
		!errors.Is(err, ErrInvalidBreakerKey) {
		t.Fatalf("empty key: baseline=%v err=%v", b, err)
	}
}

func TestParseBaselineRejectsTampering(t *testing.T) {
	t.Parallel()
	digest := sha256.Sum256([]byte("192.0.2.0/24\n198.51.100.0/24"))
	defaultRoute := netip.PrefixFrom(netip.IPv4Unspecified(), 0).String()
	tests := []struct {
		want error
		name string
		find string
		with string
	}{
		{name: "digest", find: hex.EncodeToString(digest[:]), with: strings.Repeat("0", 64)},
		{name: "uppercase digest", find: hex.EncodeToString(digest[:]), with: strings.Repeat("A", 64)},
		{name: "address count", find: `"512"`, with: `"511"`},
		{name: "padded address count", find: `"512"`, with: `"0512"`},
		{name: "numeric address count", find: `"512"`, with: `512`},
		{
			name: "mergeable siblings", find: `["192.0.2.0/24",`, with: `["192.0.2.0/25","192.0.2.128/25",`,
			want: ErrNonMinimalCover,
		},
		{
			name: "unsorted prefixes", find: `"192.0.2.0/24","198.51.100.0/24"`,
			with: `"198.51.100.0/24","192.0.2.0/24"`, want: ErrNonMinimalCover,
		},
		{
			name: "prefix of another family", find: `"198.51.100.0/24"`, with: `"2001:db8::/32"`,
			want: ErrBreakerFamilyMismatch,
		},
		{name: "unmasked prefix", find: `"192.0.2.0/24"`, with: `"192.0.2.1/24"`, want: ErrInvalidPrefix},
		{
			name: "default route", find: `"192.0.2.0/24"`, with: `"` + defaultRoute + `"`,
			want: ErrInvalidPrefix,
		},
		{
			name: "empty prefixes", find: `["192.0.2.0/24","198.51.100.0/24"]`, with: `[]`,
			want: ErrEmptyCover,
		},
		{
			name: "null prefixes", find: `["192.0.2.0/24","198.51.100.0/24"]`, with: `null`,
			want: ErrEmptyCover,
		},
		{name: "schema version", find: `"schema_version":1`, with: `"schema_version":2`},
		{name: "schema version type", find: `"schema_version":1`, with: `"schema_version":"1"`},
		{name: "fractional schema version", find: `"schema_version":1`, with: `"schema_version":1.0`},
		{name: "offset timestamp", find: `T12:00:00Z`, with: `T17:00:00+05:00`},
		{name: "fractional timestamp", find: `T12:00:00Z`, with: `T12:00:00.5Z`},
		{name: "malformed timestamp", find: `T12:00:00Z`, with: ``},
		{name: "unknown field", find: `"country"`, with: `"comment":"x","country"`},
		{name: "duplicate field", find: `"country":"UZ"`, with: `"country":"UZ","country":"UZ"`},
		{name: "inner whitespace", find: `{"addr_count"`, with: `{ "addr_count"`},
		{name: "trailing newline", find: `"target":"frr"}`, with: "\"target\":\"frr\"}\n"},
		{name: "second document", find: `"target":"frr"}`, with: `"target":"frr"}{}`},
		{name: "truncated document", find: `,"target":"frr"}`, with: ``},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			original := handBuiltBaseline()
			tampered := strings.Replace(original, tt.find, tt.with, 1)
			if tampered == original {
				t.Fatalf("pattern %q is absent from the baseline", tt.find)
			}
			b, err := ParseBaseline([]byte(tampered), breakerTestKey(FamilyIPv4, BreakerPolicyAggregate))
			if b != nil || !errors.Is(err, ErrBreakerCorruptBaseline) {
				t.Fatalf("baseline=%v err=%v, want ErrBreakerCorruptBaseline", b, err)
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestParseBaselineBoundsSizeAndKey(t *testing.T) {
	t.Parallel()
	key := breakerTestKey(FamilyIPv4, BreakerPolicyAggregate)
	for _, size := range []int{0, MaxBreakerBaselineBytes + 1} {
		if b, err := ParseBaseline(make([]byte, size), key); b != nil || !errors.Is(err, ErrBreakerCorruptBaseline) {
			t.Fatalf("size %d: baseline=%v err=%v", size, b, err)
		}
	}

	raw := []byte(handBuiltBaseline())
	otherKeys := []BreakerKey{key, key, key, key}
	otherKeys[0].Country = "KZ"
	otherKeys[1].Target = BreakerTargetFile
	otherKeys[2].Instance = "edge-2"
	otherKeys[3].Policy = BreakerPolicy201
	for _, other := range otherKeys {
		b, err := ParseBaseline(raw, other)
		if b != nil || !errors.Is(err, ErrBreakerKeyMismatch) || BreakerReasonForError(err) != ReasonCorruptBaseline {
			t.Fatalf("key %q: baseline=%v err=%v", other, b, err)
		}
	}
	b, err := ParseBaseline(raw, breakerTestKey(FamilyIPv6, BreakerPolicyAggregate))
	if b != nil || !errors.Is(err, ErrBreakerFamilyMismatch) || BreakerReasonForError(err) != ReasonFamilyMismatch {
		t.Fatalf("family mismatch: baseline=%v err=%v", b, err)
	}
	if _, err = ParseBaseline(raw, BreakerKey{}); !errors.Is(err, ErrInvalidBreakerKey) {
		t.Fatalf("empty expected key: err=%v", err)
	}

	bValid, err := ParseBaseline(raw, key)
	if err != nil {
		t.Fatalf("ParseBaseline valid raw failed: %v", err)
	}
	if _, err = bValid.encodeBounded(len(raw)); err != nil {
		t.Fatalf("encodeBounded exact size %d failed: %v", len(raw), err)
	}
	if _, err = bValid.encodeBounded(len(raw) - 1); !errors.Is(err, ErrBreakerCorruptBaseline) {
		t.Fatalf("encodeBounded(len-1) err = %v, want ErrBreakerCorruptBaseline", err)
	}
}

func TestEvaluateBreakerIPv6MappedBoundary(t *testing.T) {
	t.Parallel()
	v6Key := breakerTestKey(FamilyIPv6, BreakerPolicyAggregate)
	prev := committedBaseline(t, v6Key, 0, "::/79")
	d := requireVerdict(t, prev, breakerTestPrefixes("::1:0:0:0/80"), breakerTestLimits(v6Key), ReasonDropRatioExceeded)
	if d.Changes.DropRatio.Cmp(big.NewRat(1, 2)) != 0 || d.ChurnRatio.Cmp(big.NewRat(1, 2)) != 0 {
		t.Fatalf("IPv6 ::/79 minus ::1:0:0:0/80: drop=%s churn=%s, want 1/2 and 1/2",
			d.Changes.DropRatio, d.ChurnRatio)
	}
	if !slices.Equal(d.Changes.Removed, breakerTestPrefixes("::/80")) {
		t.Fatalf("Removed = %v, want [::/80]", d.Changes.Removed)
	}

	// ::/80 -> ::/96 must preserve exact (2^48 - 2^32)/2^48 = 65535/65536 drop ratio.
	prev80 := committedBaseline(t, v6Key, 0, "::/80")
	d80 := requireVerdict(t, prev80, breakerTestPrefixes("::/96"), breakerTestLimits(v6Key), ReasonDropRatioExceeded)
	if d80.Changes.DropRatio.Cmp(big.NewRat(65535, 65536)) != 0 {
		t.Fatalf("::/80 -> ::/96 drop ratio = %s, want 65535/65536", d80.Changes.DropRatio)
	}

	// Subtractions whose remainder is literally ::ffff:0:0/96 (4-in-6) must fail closed, never drop 2^32 addresses.
	prev95 := committedBaseline(t, v6Key, 0, "::fffe:0:0/95")
	if _, err := EvaluateBreaker(
		prev95,
		breakerTestPrefixes("::fffe:0:0/96"),
		breakerTestNow(),
		breakerTestLimits(v6Key),
	); !errors.Is(err, ErrNonMinimalCover) {
		t.Fatalf("EvaluateBreaker(::fffe:0:0/95 -> ::fffe:0:0/96) err = %v, want ErrNonMinimalCover", err)
	}
}

func TestEvaluateBreakerMaxDurationAge(t *testing.T) {
	t.Parallel()
	v6Key := breakerTestKey(FamilyIPv6, BreakerPolicyAggregate)
	// Baseline older than 292.47 years (math.MaxInt64 ns) must still trip ReasonStaleBaseline without Sub saturation.
	ancient, err := NewBreakerBaseline(
		v6Key,
		breakerTestPrefixes("2001:db8::/32"),
		time.Date(1700, time.January, 1, 0, 0, 0, 0, time.UTC),
	)
	if err != nil {
		t.Fatalf("NewBreakerBaseline ancient date failed: %v", err)
	}
	cfg := breakerTestLimits(v6Key)
	cfg.MaxBaselineAge = time.Duration(math.MaxInt64)
	requireVerdict(t, ancient, breakerTestPrefixes("2001:db8::/32"), cfg, ReasonStaleBaseline)
}

// FuzzBreakerBaselineRoundTripAndEvaluate compares the evaluator with a brute-force oracle
// over 256 host addresses, then checks that ParseBaseline accepts only canonical bytes.
func FuzzBreakerBaselineRoundTripAndEvaluate(f *testing.F) {
	f.Add([]byte{0, 8}, []byte{0, 7}, uint8(25), false, uint16(3), byte(1))
	f.Add([]byte{0, 8}, []byte{}, uint8(255), true, uint16(40), byte(0))
	f.Add([]byte{0, 7}, []byte{128, 7}, uint8(255), true, uint16(200), byte(32))
	f.Add([]byte{0, 0, 9, 1}, []byte{0, 0, 9, 1, 64, 6}, uint8(0), false, uint16(90), byte(4))

	f.Fuzz(func(t *testing.T, rawPrev, rawNext []byte, limit uint8, ipv6 bool, pos uint16, flip byte) {
		family := FamilyIPv4
		if ipv6 {
			family = FamilyIPv6
		}
		key := breakerTestKey(family, BreakerPolicyAggregate)
		prevSet := fuzzHostPrefixes(rawPrev, ipv6)
		nextSet := fuzzHostPrefixes(rawNext, ipv6)
		prev, err := NewBreakerBaseline(key, prevSet, breakerTestNow())
		if len(prevSet) == 0 {
			if prev != nil || !errors.Is(err, ErrEmptyCover) {
				t.Fatalf("empty baseline: baseline=%v err=%v", prev, err)
			}

			return
		}
		if err != nil {
			t.Fatalf("NewBreakerBaseline(%v) failed: %v", prevSet, err)
		}

		cfg := breakerTestLimits(key)
		cfg.MaxDropRatio = big.NewRat(int64(limit), 255)
		cfg.MaxChurnRatio = big.NewRat(1, 1)
		total := countHosts(prevSet, nil, ipv6)
		removed := countHosts(prevSet, nextSet, ipv6)
		added := countHosts(nextSet, prevSet, ipv6)
		want := ReasonNone
		switch {
		case len(nextSet) == 0:
			want = ReasonEmptyNext
		case removed*255 > int64(limit)*total:
			want = ReasonDropRatioExceeded
		case removed+added > total:
			want = ReasonChurnRatioExceeded
		}
		d := requireVerdict(t, prev, nextSet, cfg, want)
		if d.Changes.DropRatio.Cmp(big.NewRat(removed, total)) != 0 ||
			d.ChurnRatio.Cmp(big.NewRat(removed+added, total)) != 0 {
			t.Fatalf("ratios: drop=%s churn=%s, want %d/%d and %d/%d",
				d.Changes.DropRatio, d.ChurnRatio, removed, total, removed+added, total)
		}

		raw := requireRoundTrip(t, prev)
		mutated := slices.Clone(raw)
		mutated[int(pos)%len(mutated)] ^= flip
		parsed, err := ParseBaseline(mutated, key)
		if err != nil {
			if parsed != nil {
				t.Fatalf("ParseBaseline returned a baseline with error %v", err)
			}

			return
		}
		if again := requireRoundTrip(t, parsed); !bytes.Equal(again, mutated) {
			t.Fatalf("ParseBaseline accepted noncanonical bytes %q", mutated)
		}
	})
}

func requireRoundTrip(t *testing.T, b *BreakerBaseline) []byte {
	t.Helper()
	raw, err := b.MarshalCanonical()
	if err != nil {
		t.Fatalf("MarshalCanonical failed: %v", err)
	}
	parsed, err := ParseBaseline(raw, b.Key)
	if err != nil {
		t.Fatalf("ParseBaseline(%s) failed: %v", raw, err)
	}
	if !slices.Equal(parsed.Prefixes, b.Prefixes) || !parsed.RecordedAt.Equal(b.RecordedAt) ||
		parsed.AddrCount.Cmp(b.AddrCount) != 0 {
		t.Fatalf("round trip changed the baseline: got %+v, want %+v", parsed, b)
	}

	return raw
}

func fuzzHost(last byte, ipv6 bool) netip.Addr {
	if !ipv6 {
		return netip.AddrFrom4([4]byte{192, 0, 2, last})
	}
	raw := netip.MustParseAddr("2001:db8::").As16()
	raw[len(raw)-1] = last

	return netip.AddrFrom16(raw)
}

func fuzzHostPrefixes(raw []byte, ipv6 bool) []netip.Prefix {
	const maxItems = 16
	var out []netip.Prefix
	for i := 0; i+1 < len(raw) && len(out) < maxItems; i += 2 {
		addr := fuzzHost(raw[i], ipv6)
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()-int(raw[i+1]%9)).Masked())
	}

	return out
}

// countHosts counts host addresses covered by include and not covered by exclude.
func countHosts(include, exclude []netip.Prefix, ipv6 bool) int64 {
	var count int64
	for last := range 256 {
		addr := fuzzHost(byte(last), ipv6)
		contains := func(p netip.Prefix) bool { return p.Contains(addr) }
		if slices.ContainsFunc(include, contains) && !slices.ContainsFunc(exclude, contains) {
			count++
		}
	}

	return count
}

func TestBreakerCycleID(t *testing.T) {
	t.Parallel()
	key := breakerTestKey(FamilyIPv4, BreakerPolicy201)
	ps := breakerTestPrefixes("192.0.2.0/24")
	for _, cycle := range []string{"", "aB09_-"} {
		b, err := NewBreakerBaselineWithCycle(key, ps, breakerTestNow(), cycle)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := b.MarshalCanonical()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "cycle_id") != (cycle != "") {
			t.Fatal(string(raw))
		}
		decoded, err := ParseBaseline(raw, key)
		if err != nil || decoded.CycleID != cycle {
			t.Fatalf("cycle %q: %v", cycle, err)
		}
	}
	for _, bad := range []string{"a/b", " ", strings.Repeat("a", 65)} {
		if _, err := NewBreakerBaselineWithCycle(key, ps, breakerTestNow(), bad); !errors.Is(err, ErrBreakerCorruptBaseline) {
			t.Fatalf("cycle %q: %v", bad, err)
		}
	}
}

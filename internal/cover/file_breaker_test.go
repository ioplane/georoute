package cover

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"testing"
)

func TestFileBreakerMatchesBatch(t *testing.T) {
	t.Parallel()
	key := breakerTestKey(FamilyIPv4, BreakerPolicyAggregate)
	key.Target = BreakerTargetFile
	wide := breakerTestPrefixes("192.0.2.0/24", "198.51.100.0/24")
	sparse := breakerTestPrefixes("192.0.2.0/24")
	// The first match shifts the 128 children of the second parent across a batch boundary.
	for addr := wide[1].Addr(); wide[1].Contains(addr); addr = addr.Next().Next() {
		sparse = append(sparse, netip.PrefixFrom(addr, ipv4Bits))
	}
	checkFileBreaker(t, key, wide, sparse)
	checkFileBreaker(t, key, sparse, wide)
	prev := breakerTestPrefixes("192.0.2.0/24", "198.51.100.0/25")
	for _, next := range [][]netip.Prefix{
		nil, prev,
		breakerTestPrefixes("203.0.113.0/24"),
		breakerTestPrefixes("192.0.2.0/26", "192.0.2.128/25", "198.51.100.0/24"),
	} {
		checkFileBreaker(t, key, prev, next)
	}
}

func checkFileBreaker(t *testing.T, key BreakerKey, old, next []netip.Prefix) {
	t.Helper()
	cfg := breakerTestLimits(key)
	prev, err := NewBreakerBaseline(key, old, breakerTestNow())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := prev.MarshalCanonical()
	if err != nil {
		t.Fatal(err)
	}
	want := mustEvaluate(t, prev, next, cfg)
	s := NewFileBreaker(cfg, bytes.NewReader(raw))
	var body bytes.Buffer
	for _, p := range next {
		if err = s.Add(p, &body); err != nil {
			t.Fatal(err)
		}
	}
	d, evalErr := s.Evaluate(t.Context(), breakerTestNow(), "")
	if evalErr != nil || d.Allowed != want.Allowed || d.TripReason != want.TripReason ||
		d.Changes.DropRatio.Cmp(want.Changes.DropRatio) != 0 || d.ChurnRatio.Cmp(want.ChurnRatio) != 0 {
		t.Fatalf("stream %+v, batch %+v, error %v", d, want, evalErr)
	}
	if len(next) == 0 {
		return
	}
	head, tail, frameErr := s.Frame(breakerTestNow())
	if frameErr != nil {
		t.Fatal(frameErr)
	}
	data := bytes.Join([][]byte{head, body.Bytes(), tail}, nil)
	got, parseErr := ParseBaseline(data, key)
	if parseErr != nil || RenderLines(got.Prefixes) != RenderLines(next) {
		t.Fatalf("invalid streamed baseline %s: %v", data, parseErr)
	}
}

func TestFileBreakerCycleSizeBeforePublish(t *testing.T) {
	t.Parallel()
	key := breakerTestKey(FamilyIPv4, BreakerPolicyAggregate)
	key.Target = BreakerTargetFile
	s := NewFileBreaker(breakerTestLimits(key), nil)
	if err := s.Add(netip.MustParsePrefix("192.0.2.0/24"), io.Discard); err != nil {
		t.Fatal(err)
	}
	now := breakerTestNow()
	head, tail, err := s.Frame(now)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a staged body that exactly fits the legacy frame.
	s.next.size = MaxBreakerBaselineBytes - len(head) - len(tail)
	if _, _, err = s.Frame(now); err != nil {
		t.Fatal(err)
	}
	d, err := s.Evaluate(t.Context(), now, "cycle-1")
	if !errors.Is(err, ErrBreakerCorruptBaseline) || d.Allowed || d.TripReason != ReasonCorruptBaseline {
		t.Fatalf("oversized baseline: %+v, %v", d, err)
	}
}

func TestFileBreakerRejectsDamagedBaseline(t *testing.T) {
	t.Parallel()
	key := breakerTestKey(FamilyIPv4, BreakerPolicyAggregate)
	key.Target = BreakerTargetFile
	cfg := breakerTestLimits(key)
	cfg.Override = true
	raw, err := committedBaseline(t, key, 0, "192.0.2.0/24").MarshalCanonical()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		nil, raw[:len(raw)-1], append(bytes.Clone(raw), '\n'),
		bytes.Replace(raw, []byte("/24"), []byte("/25"), 1),
		bytes.Replace(raw, []byte("192.0.2.0/24"), []byte("192.0.2.0/25\",\"192.0.2.128/25"), 1),
		bytes.Replace(raw, []byte("aggregate"), []byte("201"), 1),
	} {
		s := NewFileBreaker(cfg, bytes.NewReader(bad))
		if err = s.Add(netip.MustParsePrefix("192.0.2.0/24"), io.Discard); err != nil {
			t.Fatal(err)
		}
		d, evalErr := s.Evaluate(t.Context(), breakerTestNow(), "")
		if !errors.Is(evalErr, ErrBreakerCorruptBaseline) || d.Allowed || d.TripReason != ReasonCorruptBaseline {
			t.Fatalf("accepted %q: %+v, %v", bad, d, evalErr)
		}
	}
}

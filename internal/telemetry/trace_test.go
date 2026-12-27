package telemetry

import (
	"context"
	"strings"
	"testing"
)

const (
	testTrace = "0123456789abcdef0123456789abcdef"
	testSpan  = "0123456789abcdef"
)

func TestTraceIdentifiers(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		newID func() string
		valid func(string) bool
		id    string
	}{
		{NewTraceID, ValidTraceID, testTrace},
		{NewSpanID, ValidSpanID, testSpan},
	} {
		if !tc.valid(tc.id) || !tc.valid(strings.Repeat("0", len(tc.id)-1)+"1") {
			t.Fatalf("rejected valid identifier of length %d", len(tc.id))
		}
		for _, bad := range []string{
			"", tc.id[1:], tc.id + "0", strings.ToUpper(tc.id), "g" + tc.id[1:], strings.Repeat("0", len(tc.id)),
		} {
			if tc.valid(bad) {
				t.Errorf("accepted %q", bad)
			}
		}
		seen := make(map[string]bool)
		for range 128 {
			id := tc.newID()
			if len(id) != len(tc.id) || !tc.valid(id) || seen[id] {
				t.Fatalf("invalid or repeated identifier %q", id)
			}
			seen[id] = true
		}
	}
}

func TestTraceContext(t *testing.T) {
	t.Parallel()

	var empty context.Context
	if TraceIDFromContext(empty) != "" || SpanIDFromContext(empty) != "" || RunIDFromContext(empty) != "" {
		t.Fatal("unexpected IDs in nil context")
	}
	ctx := ContextWithTrace(empty, "bad", "bad")
	if ctx == nil || TraceIDFromContext(ctx) != "" || SpanIDFromContext(ctx) != "" {
		t.Fatal("invalid IDs entered context")
	}
	const (
		traceB = "fedcba9876543210fedcba9876543210"
		spanB  = "1111111111111111"
	)
	parent := ContextWithTrace(ContextWithRunID(empty, "cycle"), testTrace, testSpan)
	child := ContextWithSpan(parent, spanB)
	if RunIDFromContext(child) != "cycle" || TraceIDFromContext(child) != testTrace ||
		SpanIDFromContext(child) != spanB || SpanIDFromContext(parent) != testSpan {
		t.Fatal("span update changed the parent or lost correlation")
	}

	for _, tc := range []struct {
		name      string
		traceIn   string
		spanIn    string
		wantTrace string
		wantSpan  string
	}{
		{"valid trace invalid span", traceB, "bad", testTrace, spanB},
		{"invalid trace valid span", "bad", "2222222222222222", testTrace, spanB},
		{"both invalid", "bad", "bad", testTrace, spanB},
		{"both valid atomic replace", traceB, "2222222222222222", traceB, "2222222222222222"},
	} {
		updated := ContextWithTrace(ContextWithRunID(child, ""), tc.traceIn, tc.spanIn)
		if TraceIDFromContext(updated) != tc.wantTrace || SpanIDFromContext(updated) != tc.wantSpan {
			t.Errorf("%s: got (%q, %q), want (%q, %q)",
				tc.name, TraceIDFromContext(updated), SpanIDFromContext(updated), tc.wantTrace, tc.wantSpan)
		}
	}
}

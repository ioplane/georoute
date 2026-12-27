package telemetry

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type secretGroup struct{}

func (secretGroup) LogValue() slog.Value {
	return slog.GroupValue(slog.String("X-Auth-Token", "hidden"), slog.String("target", "frr"))
}

func testLogger(t *testing.T, format string, buf *bytes.Buffer) *slog.Logger {
	t.Helper()
	logger, err := NewLogger(format, DefaultLogLevel, buf)
	if err != nil {
		t.Fatal(err)
	}

	return logger
}

func TestLogCorrelation(t *testing.T) {
	t.Parallel()
	ctx := ContextWithTrace(ContextWithRunID(t.Context(), "cycle"), testTrace, testSpan)
	for _, format := range []string{LogFormatJSON, LogFormatText} {
		var buf bytes.Buffer
		logger := testLogger(t, format, &buf)
		logger.InfoContext(ctx, "injected")
		child := WithCycleCorrelation(logger, "cycle", testTrace, testSpan)
		child.InfoContext(ctx, "attached")
		child.InfoContext(ctx, "explicit", slog.String("trace_id", testTrace), slog.String("run_id", "cycle"))
		child.Info("standalone")
		child.WithGroup("request").InfoContext(ctx, "grouped", slog.Int("count", 1))
		logger.WithGroup("request").InfoContext(ctx, "ctx-grouped", slog.Int("count", 2))
		logger.WithGroup("outer").WithGroup("inner").InfoContext(ctx, "nested-grouped", slog.Int("count", 3))
		logger.InfoContext(ctx, "inline", slog.Group("", slog.String("run_id", "cycle")))
		for line := range strings.SplitSeq(strings.TrimSpace(buf.String()), "\n") {
			for _, field := range []string{"run_id", "trace_id", "span_id", "cycle", testTrace} {
				if strings.Count(line, field) != 1 {
					t.Errorf("expected one %q in %s", field, line)
				}
			}
			for _, nested := range []string{
				"request.run_id", "request.trace_id", "request.span_id",
				"outer.run_id", "outer.trace_id", "outer.span_id",
				`"request":{"run_id"`, `"outer":{"run_id"`,
			} {
				if strings.Contains(line, nested) {
					t.Errorf("group moved correlation ID (%s): %s", nested, line)
				}
			}
			if format == LogFormatJSON {
				var obj map[string]any
				if err := json.Unmarshal([]byte(line), &obj); err != nil {
					t.Fatalf("unmarshal %s: %v", line, err)
				}
				if obj["run_id"] != "cycle" || obj["trace_id"] != testTrace || obj["span_id"] != testSpan {
					t.Errorf("missing top-level JSON IDs: %v", obj)
				}
			}
			if !strings.Contains(line, "span_id="+testSpan) && !strings.Contains(line, `"span_id":"`+testSpan+`"`) {
				t.Errorf("missing span in %s", line)
			}
		}
		buf.Reset()
		const childSpan = "2222222222222222"
		groupedParent := child.WithGroup("request")
		groupedChild := WithSpanID(groupedParent, childSpan)
		groupedChild.Info("child-after-group", slog.Int("count", 4))
		groupedParent.Info("parent-after-group", slog.Int("count", 5))
		lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
		if len(lines) != 2 {
			t.Fatalf("expected 2 lines, got %d: %s", len(lines), buf.String())
		}
		for idx, wantSpan := range []string{childSpan, testSpan} {
			line := lines[idx]
			if strings.Count(line, "span_id") != 1 || strings.Contains(line, "request.span_id") {
				t.Errorf("line %d span_id missing, nested, or duplicated: %s", idx, line)
			}
			if format == LogFormatJSON {
				var obj map[string]any
				if err := json.Unmarshal([]byte(line), &obj); err != nil {
					t.Fatalf("unmarshal line %d %s: %v", idx, line, err)
				}
				if obj["span_id"] != wantSpan || obj["trace_id"] != testTrace || obj["run_id"] != "cycle" {
					t.Errorf("line %d top-level IDs = %v, want span_id=%s", idx, obj, wantSpan)
				}
				if req, ok := obj["request"].(map[string]any); ok {
					if _, hasNested := req["span_id"]; hasNested {
						t.Errorf("line %d nested span_id in request: %v", idx, req)
					}
				}
			} else if !strings.Contains(" "+line+" ", " span_id="+wantSpan+" ") {
				t.Errorf("line %d missing top-level text span_id=%s: %s", idx, wantSpan, line)
			}
		}
		buf.Reset()
		logger.WithGroup("credentials").InfoContext(ctx, "secret-group", slog.String("value", "hidden"))
		secretLine := buf.String()
		if strings.Contains(secretLine, "hidden") || !strings.Contains(secretLine, testTrace) ||
			!strings.Contains(secretLine, testSpan) || !strings.Contains(secretLine, "cycle") {
			t.Errorf("secret group leaked value or redacted top-level IDs: %s", secretLine)
		}
		buf.Reset()
		WithCycleCorrelation(logger, "", "bad", "bad").Info("absent")
		if strings.Contains(buf.String(), "_id") {
			t.Errorf("invalid IDs: %s", buf.String())
		}
	}
}

func TestLogRedaction(t *testing.T) {
	t.Parallel()
	const (
		url = "https://user:hidden@example.com/path?token=hidden&ok=1"
		pem = "-----BEGIN RSA PRIVATE KEY-----\nhidden\n-----END RSA PRIVATE KEY-----"
	)
	for _, format := range []string{LogFormatJSON, LogFormatText} {
		var buf bytes.Buffer
		logger := testLogger(t, format, &buf)
		group := slog.Group("nested", slog.Any("fields", secretGroup{}), slog.String("token", "hidden"))
		child := logger.With(group, slog.String("client_secret", "hidden"), slog.String("country", "ru"),
			slog.Any("cause", errors.New("Bearer hidden")), slog.String("body", pem))
		child.Info("Bearer hidden", slog.String("api_key", "hidden"), slog.String("password", "hidden"),
			slog.String("cookie", "hidden"), slog.String("private_key", "hidden"), slog.String("hmac", "hidden"),
			slog.String("authorization", "hidden"), slog.String("token", "hidden"),
			slog.Any("err", errors.New("Basic hidden== "+url+" "+pem)), slog.String("token_file", "/tokens"),
			slog.String("key_file", "/keys"), slog.String("state_file", "/state"), slog.Group("outer", group))
		logger.WithGroup("credentials").Info("group", slog.String("value", "hidden"))
		got := buf.String()
		if strings.Contains(got, "hidden") || strings.Contains(got, "PRIVATE KEY") || strings.Contains(got, "user:") {
			t.Errorf("secret leaked: %s", got)
		}
		for _, want := range []string{
			"Bearer [REDACTED]", "Basic [REDACTED]", "https://[REDACTED]@example.com/path?token=[REDACTED]",
			"ok=1", "country", "ru", "target", "frr", "/tokens", "/keys", "/state",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("missing %q in %s", want, got)
			}
		}
		if group.Value.Group()[1].Value.String() != "hidden" {
			t.Fatal("handler mutated caller group")
		}
	}
}

func TestSecretPatterns(t *testing.T) {
	t.Parallel()
	for key := range strings.FieldsSeq("access_token refresh_token id_token auth_token api_token bearer_token session_token " +
		"secret passwd pwd passphrase proxy_authorization apikey access_key secret_key private_key signing_key " +
		"master_key manifest_key hmac cookie Set-Cookie credential credentials x_api_key X-API-Key x_auth_token " +
		"request.password.value upstream_client_secret config.private.key") {
		if !secretKey(key) {
			t.Errorf("missed secret key %q", key)
		}
	}
	for key := range strings.FieldsSeq("token_file manifest_key_file password_path lock_file cache_key public_key tokenizer") {
		if secretKey(key) {
			t.Errorf("redacted safe key %q", key)
		}
	}
	for key := range strings.FieldsSeq("token api_key apikey key access_token secret password auth") {
		attr := redactAttr(slog.String("token_file", "?"+key+"=hidden&ok=1"), false)
		if attr.Value.String() != "?"+key+"=[REDACTED]&ok=1" {
			t.Errorf("unexpected query: %s", attr.Value)
		}
	}
}

func TestConcurrentLogChildren(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	parent := testLogger(t, LogFormatJSON, &buf).With(slog.String("country", "ru"))
	var wg sync.WaitGroup
	const workers = 16
	for i := range workers {
		wg.Go(func() {
			id := strconv.Itoa(i)
			child := parent.With(slog.String("worker", id)).WithGroup("request")
			child.Info("child", slog.String("id", id), slog.String("token", "hidden"))
			parent.Info("parent")
		})
	}
	wg.Wait()
	seen := make(map[string]bool)
	for line := range strings.SplitSeq(strings.TrimSpace(buf.String()), "\n") {
		var rec struct {
			Request map[string]string `json:"request"`
			Worker  string            `json:"worker"`
			Message string            `json:"msg"`
			Country string            `json:"country"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		if rec.Country != "ru" {
			t.Errorf("missing parent field: %s", line)
		}
		if rec.Message == "parent" {
			if rec.Worker != "" || rec.Request != nil {
				t.Errorf("child fields in parent: %s", line)
			}

			continue
		}
		if rec.Worker != rec.Request["id"] || rec.Request["token"] != redacted {
			t.Errorf("unexpected child: %s", line)
		}
		seen[rec.Worker] = true
	}
	if len(seen) != workers || strings.Count(buf.String(), "\n") != 2*workers {
		t.Fatalf("incomplete output: %s", buf.String())
	}
}

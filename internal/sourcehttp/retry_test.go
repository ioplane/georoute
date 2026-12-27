package sourcehttp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"testing"
	"testing/synctest"
	"time"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestRetryAfter(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, time.January, 1, 12, 0, 0, 0, time.UTC)
	next := now.Add(2 * time.Minute)
	for _, header := range []string{
		"120", next.Format(http.TimeFormat), next.Format(time.RFC1123), next.Format(time.RFC850), next.Format(time.ANSIC),
	} {
		t.Run(header, func(t *testing.T) {
			t.Parallel()
			var wait time.Duration
			retry := Retry{
				Attempts: 2, Now: func() time.Time { return now },
				Sleep: func(_ context.Context, delay time.Duration) error {
					wait = delay

					return nil
				},
			}
			attempts := 0
			err := retry.Do(t.Context(), func() error {
				attempts++
				if attempts == 1 {
					return &transientError{cause: context.DeadlineExceeded, after: header}
				}

				return nil
			})
			if err != nil || attempts != 2 || wait <= 2*time.Minute || wait > 2*time.Minute+256*time.Millisecond {
				t.Fatalf("attempts=%d wait=%s err=%v", attempts, wait, err)
			}
		})
	}
	for _, header := range []string{
		"", "-1", "+120", "-999999999999999999999", "999999999999999999999x", "malformed",
		now.Add(-time.Minute).Format(http.TimeFormat),
	} {
		if delay := retryAfter(header, now); delay != 0 {
			t.Fatalf("unexpected server delay for %q: %s", header, delay)
		}
	}
}

func TestRetryBudgetAndCancellation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for _, header := range []string{"120", "9223372036854775807", "9999999999999999999999999999999"} {
		retry := Retry{
			Attempts: 3,
			Sleep: func(context.Context, time.Duration) error {
				t.Error("wait exceeded budget")

				return context.Canceled
			},
		}
		err := retry.Do(ctx, func() error {
			return &transientError{cause: context.DeadlineExceeded, after: header}
		})
		if !Transient(err) || ctx.Err() != nil {
			t.Fatalf("lost transient failure: %v", err)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		run, stop := context.WithCancel(t.Context())
		defer stop()
		go func() {
			synctest.Wait()
			stop()
		}()
		calls := 0
		err := (Retry{Attempts: 3, BaseDelay: time.Hour}).Do(run, func() error {
			calls++

			return Transport(context.DeadlineExceeded, ErrValidators)
		})
		if !errors.Is(err, context.Canceled) || Transient(err) || calls != 1 {
			t.Fatalf("cancellation: calls=%d err=%v", calls, err)
		}
	})
	delay, err := (Retry{BaseDelay: math.MaxInt64}).delay(2, "", time.Now())
	if err != nil || delay != math.MaxInt64 {
		t.Fatalf("base delay overflow: %s, %v", delay, err)
	}
}

func TestTransportClassification(t *testing.T) {
	t.Parallel()
	for _, cause := range []error{
		context.Canceled,
		x509.UnknownAuthorityError{},
		x509.CertificateInvalidError{},
		tls.AlertError(42),
		&tls.CertificateVerificationError{Err: x509.HostnameError{}},
		errors.New("unexpected failure"),
	} {
		err := Transport(&url.Error{Op: "Get", URL: "confidential", Err: cause}, ErrValidators)
		if Transient(err) || !errors.Is(err, ErrValidators) {
			t.Fatalf("unexpected classification for %T", cause)
		}
	}
	for _, code := range []int{304, 400, 401, 403, 404, 408, 429, 500, 503, 599, 600} {
		err := Status(&http.Response{StatusCode: code}, ErrValidators)
		want := code == 408 || code == 429 || (code >= 500 && code < 600)
		if Transient(err) != want {
			t.Fatalf("status %d: transient=%t", code, Transient(err))
		}
	}
}

func TestInvalidValidators(t *testing.T) {
	t.Parallel()
	for _, headers := range []http.Header{
		{"Etag": {"*"}},
		{"Etag": {"\"first\"", "\"second\""}},
		{"Etag": {"\"bad\r\n\""}},
		{"Last-Modified": {"unknown"}},
		{"Last-Modified": {""}},
		{"Etag": {""}},
	} {
		var v Validators
		if err := v.Update(headers); !errors.Is(err, ErrValidators) {
			t.Fatalf("accepted invalid headers %v", headers)
		}
	}
}

type handshakeTimeout struct{}

func (handshakeTimeout) RoundTrip(req *http.Request) (*http.Response, error) {
	trace := httptrace.ContextClientTrace(req.Context())
	trace.TLSHandshakeStart()

	return nil, context.DeadlineExceeded
}

func TestHandshakeTimeoutIsPermanent(t *testing.T) {
	t.Parallel()
	client := &http.Client{Transport: handshakeTimeout{}}
	ctx, classify := TraceHandshake(t.Context(), ErrValidators)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.org", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if resp != nil {
		if closeErr := resp.Body.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal("unexpected handshake success")
	}
	if err == nil {
		t.Fatal("missing handshake error")
	}
	err = classify(err)
	if !errors.Is(err, ErrValidators) || Transient(err) {
		t.Fatalf("retried handshake failure: %v", err)
	}
}

func TestFinalRequestValidators(t *testing.T) {
	t.Parallel()
	v := Validators{ETag: `"one"`, LastModified: "Sun, 06 Nov 1994 08:49:37 GMT"}
	resp := &http.Response{StatusCode: http.StatusNotModified, Header: make(http.Header)}
	if v.Matches(resp) {
		t.Fatal("accepted 304 without a request")
	}
	h := make(http.Header)
	resp.Request = &http.Request{Header: h}
	v.Apply(h)
	if v.Matches(resp) {
		t.Fatal("accepted empty 304 for a stored ETag")
	}
	resp.Header.Set(modifiedHeader, v.LastModified)
	if v.Matches(resp) {
		t.Fatal("accepted a date instead of the stored ETag")
	}
	resp.Header.Set(etagHeader, v.ETag)
	if !v.Matches(resp) {
		t.Fatal("rejected matching validators")
	}
	h.Del(sinceHeader)
	if v.Matches(resp) {
		t.Fatal("accepted missing date")
	}
	v.Apply(h)
	h.Add(matchHeader, v.ETag)
	if v.Matches(resp) {
		t.Fatal("accepted duplicate validator")
	}
	v.Apply(h)
	h.Set(matchHeader, `"other"`)
	if v.Matches(resp) {
		t.Fatal("accepted another generation")
	}
	v.Apply(h)
	resp.Header.Set(etagHeader, `W/"other"`)
	if v.Matches(resp) {
		t.Fatal("accepted unrelated weak ETag")
	}
	resp.Header.Set(etagHeader, `W/"one"`)
	if v.Matches(resp) {
		t.Fatal("accepted a weak ETag for a strong ETag")
	}
	v.ETag = `W/"one"`
	v.Apply(h)
	if !v.Matches(resp) {
		t.Fatal("rejected an exact weak ETag match")
	}
}

func TestLastModifiedRevalidation(t *testing.T) {
	t.Parallel()
	v := Validators{LastModified: "Sun, 06 Nov 1994 08:49:37 GMT"}
	req := &http.Request{Header: make(http.Header)}
	v.Apply(req.Header)
	resp := &http.Response{StatusCode: http.StatusNotModified, Request: req, Header: make(http.Header)}
	if v.Matches(resp) {
		t.Fatal("accepted empty 304 for a stored date")
	}
	resp.Header.Set(modifiedHeader, "Sun, 06 Nov 1994 08:49:38 GMT")
	if v.Matches(resp) {
		t.Fatal("accepted a changed date without a new body")
	}
	resp.Header.Set(modifiedHeader, v.LastModified)
	if !v.Matches(resp) {
		t.Fatal("rejected the stored date")
	}
}

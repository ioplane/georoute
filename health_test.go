package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLastSuccess_WriteRead(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "last-success-ru")

	err := writeLastSuccess(path)
	if err != nil {
		t.Fatalf("writeLastSuccess: %v", err)
	}

	age, err := lastSuccessAge(path)
	if err != nil {
		t.Fatalf("lastSuccessAge: %v", err)
	}
	if age > 5*time.Second {
		t.Errorf("age too large for fresh file: %v", age)
	}
}

func TestLastSuccess_MissingFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "missing")

	_, err := lastSuccessAge(path)
	if !errors.Is(err, errLastSuccessMissing) {
		t.Errorf("expected errLastSuccessMissing, got %v", err)
	}
}

func TestHealthServer_LiveAlways200(t *testing.T) {
	t.Parallel()
	hs := newTestHealthServer(t, filepath.Join(t.TempDir(), "no-such-file"), 24*time.Hour)

	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/live", http.NoBody)
	hs.handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("/live = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
}

func TestHealthServer_ReadyBeforeFirstSuccess(t *testing.T) {
	t.Parallel()
	hs := newTestHealthServer(t, filepath.Join(t.TempDir(), "missing"), 24*time.Hour)

	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/ready", http.NoBody)
	hs.handler().ServeHTTP(rec, req)

	if rec.Code == http.StatusOK {
		t.Errorf("/ready returned 200 before first success — should be 5xx (body: %s)", rec.Body.String())
	}
}

func TestHealthServer_ReadyAfterFreshSuccess(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "last-success-ru")
	err := writeLastSuccess(path)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	hs := newTestHealthServer(t, path, 24*time.Hour)

	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/ready", http.NoBody)
	hs.handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("/ready = %d after fresh success, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
}

func TestHealthServer_ReadyStaleSuccess(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "last-success-ru")
	err := writeLastSuccess(path)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	old := time.Now().Add(-25 * time.Hour)
	err = os.Chtimes(path, old, old)
	if err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	hs := newTestHealthServer(t, path, 24*time.Hour)

	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/ready", http.NoBody)
	hs.handler().ServeHTTP(rec, req)

	if rec.Code == http.StatusOK {
		t.Errorf("/ready = 200 with stale last-success — should be 5xx (body: %s)", rec.Body.String())
	}
}

func TestHealthServer_PProfDisabledByDefaultAndOptIn(t *testing.T) {
	t.Parallel()
	defaultHS := newTestHealthServer(t, filepath.Join(t.TempDir(), "missing"), 24*time.Hour)
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/debug/pprof/", http.NoBody)
	defaultHS.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("default /debug/pprof/ = %d, want 404 when --enable-pprof is false", rec.Code)
	}

	optInHS, err := newHealthServerOpts(":0", filepath.Join(t.TempDir(), "missing"), "ru", 24*time.Hour, true)
	if err != nil {
		t.Fatalf("newHealthServerOpts: %v", err)
	}
	t.Cleanup(optInHS.stopBackgroundLoop)

	rec = httptest.NewRecorder()
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/debug/pprof/", http.NoBody)
	optInHS.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("opt-in /debug/pprof/ = %d, want 200 when --enable-pprof is true", rec.Code)
	}
}

func TestHealthServer_StartShutdownLifecycle(t *testing.T) {
	t.Parallel()
	hs := newTestHealthServer(t, filepath.Join(t.TempDir(), "missing"), 24*time.Hour)

	lc := &net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listener: %v", err)
	}
	addr := "http://" + ln.Addr().String()

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- hs.serve(ln)
	}()

	client := &http.Client{Timeout: 200 * time.Millisecond}
	deadline := time.Now().Add(2 * time.Second)
	var resp *http.Response
	for time.Now().Before(deadline) {
		req, reqErr := http.NewRequestWithContext(context.Background(), http.MethodGet, addr+"/live", http.NoBody)
		if reqErr != nil {
			t.Fatalf("build request: %v", reqErr)
		}
		resp, err = client.Do(req)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("server never came up: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("/live HTTP %d", resp.StatusCode)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err = hs.shutdown(shutdownCtx)
	if err != nil {
		t.Errorf("shutdown: %v", err)
	}
	err = <-doneCh
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("serve returned %v, want nil or ErrServerClosed", err)
	}
}

//nolint:unparam // maxAge varies across future tests; keep the signature flexible
func newTestHealthServer(t *testing.T, lastSuccessPath string, maxAge time.Duration) *healthServer {
	t.Helper()
	hs, err := newHealthServer(":0", lastSuccessPath, "ru", maxAge)
	if err != nil {
		t.Fatalf("newHealthServer: %v", err)
	}
	t.Cleanup(func() {
		hs.stopBackgroundLoop()
	})

	return hs
}

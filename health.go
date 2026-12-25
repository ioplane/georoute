package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/AOzhogin/healthcheck"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const (
	lastSuccessDirMode = 0o750
	httpReadHdrTimeout = 5 * time.Second
	httpRWTimeout      = 10 * time.Second
	httpIdleTimeout    = 60 * time.Second
)

var (
	errLastSuccessMissing = errors.New("last-success file missing")
	errLastSuccessStale   = errors.New("last-success older than max age")
)

// writeLastSuccess records that a successful refresh completed atomically.
func writeLastSuccess(path string) error {
	dir := filepath.Dir(path)
	err := os.MkdirAll(dir, lastSuccessDirMode)
	if err != nil {
		return fmt.Errorf("mkdir last-success dir %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("create temp last-success: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		closeBestEffort(tmp)
		removeBestEffort(tmpName)
	}
	_, err = tmp.WriteString(time.Now().UTC().Format(time.RFC3339) + "\n")
	if err != nil {
		cleanup()

		return fmt.Errorf("write last-success: %w", err)
	}
	err = tmp.Chmod(configFileMode)
	if err != nil {
		cleanup()

		return fmt.Errorf("chmod last-success: %w", err)
	}
	err = tmp.Sync()
	if err != nil {
		cleanup()

		return fmt.Errorf("sync last-success: %w", err)
	}
	err = tmp.Close()
	if err != nil {
		removeBestEffort(tmpName)

		return fmt.Errorf("close last-success: %w", err)
	}
	err = os.Rename(tmpName, path)
	if err != nil {
		removeBestEffort(tmpName)

		return fmt.Errorf("rename last-success: %w", err)
	}

	return nil
}

// lastSuccessAge returns how long ago the marker was written.
func lastSuccessAge(path string) (time.Duration, error) {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, fmt.Errorf("%w: %s", errLastSuccessMissing, path)
		}

		return 0, fmt.Errorf("stat last-success %s: %w", path, err)
	}

	return time.Since(info.ModTime()), nil
}

// healthServer hosts /live, /ready, /health, /metrics, and optionally
// /debug/pprof/* when explicitly enabled via --enable-pprof.
type healthServer struct {
	hc              healthcheck.HealthCheck
	srv             *http.Server
	registry        *prometheus.Registry
	metrics         *metrics
	ln              net.Listener
	lastSuccessPath string
	addr            string
	maxAge          time.Duration
	stopBgOnce      sync.Once
	enablePprof     bool
}

func newHealthServer(addr, lastSuccessPath, country string, maxAge time.Duration) (*healthServer, error) {
	return newHealthServerOpts(addr, lastSuccessPath, country, maxAge, false)
}

func newHealthServerOpts(
	addr, lastSuccessPath, country string,
	maxAge time.Duration,
	enablePprof bool,
) (*healthServer, error) {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector())
	reg.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	reg.MustRegister(collectors.NewBuildInfoCollector())

	m := newMetrics(reg, country)
	hc := healthcheck.New(
		healthcheck.WithSuccessStatus(http.StatusOK),
		healthcheck.WithErrorStatus(http.StatusServiceUnavailable),
		healthcheck.WithMetricsRegistry(reg),
	)

	checkErr := hc.Add("last-success", lastSuccessPath, func(_ context.Context) error {
		age, err := lastSuccessAge(lastSuccessPath)
		if err != nil {
			return err
		}
		if age < 0 || age > maxAge {
			return fmt.Errorf("%w: %s ago (max %s)", errLastSuccessStale, age.Round(time.Second), maxAge)
		}

		return nil
	})
	if checkErr != nil {
		return nil, fmt.Errorf("register last-success check: %w", checkErr)
	}

	mux := buildHealthMux(hc, reg, enablePprof)
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: httpReadHdrTimeout,
		ReadTimeout:       httpRWTimeout,
		WriteTimeout:      httpRWTimeout,
		IdleTimeout:       httpIdleTimeout,
	}

	return &healthServer{
		hc:              hc,
		srv:             srv,
		registry:        reg,
		metrics:         m,
		lastSuccessPath: lastSuccessPath,
		addr:            addr,
		maxAge:          maxAge,
		enablePprof:     enablePprof,
	}, nil
}

func buildHealthMux(hc healthcheck.HealthCheck, reg *prometheus.Registry, enablePprof bool) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc(healthcheck.HandlerLive, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc(healthcheck.HandlerReady, hc.HandlerHealth)
	mux.HandleFunc(healthcheck.HandlerStartup, hc.HandlerHealth)
	mux.HandleFunc(healthcheck.HandlerHealthCheck, hc.HandlerHealth)
	if enablePprof {
		mux.HandleFunc(healthcheck.HandlerDebug, hc.HandlerPProf)
	}
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{
		Registry: reg,
	}))

	return mux
}

func (h *healthServer) endpointsSummary() string {
	if h.enablePprof {
		return "/live /ready /metrics /debug/pprof/"
	}

	return "/live /ready /metrics"
}

func (h *healthServer) handler() http.Handler {
	return h.srv.Handler
}

func (h *healthServer) preBind(ctx context.Context) error {
	if h.ln != nil {
		return nil
	}
	lc := &net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", h.addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", h.addr, err)
	}
	h.ln = ln

	return nil
}

func (h *healthServer) start(ctx context.Context) error {
	if h.ln == nil {
		err := h.preBind(ctx)
		if err != nil {
			return err
		}
	}
	h.hc.Start()

	return h.serve(h.ln)
}

func (h *healthServer) serve(ln net.Listener) error {
	err := h.srv.Serve(ln)
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}

	return nil
}

func (h *healthServer) shutdown(ctx context.Context) error {
	err := h.srv.Shutdown(ctx)
	h.stopBackgroundLoop()
	if err != nil {
		return fmt.Errorf("http shutdown: %w", err)
	}

	return nil
}

func (h *healthServer) stopBackgroundLoop() {
	h.stopBgOnce.Do(func() {
		h.hc.Shutdown()
	})
}

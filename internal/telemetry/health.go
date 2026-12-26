package telemetry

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

	"github.com/ioplane/georoute/internal/fsio"
)

const (
	httpReadHdrTimeout = 5 * time.Second
	httpRWTimeout      = 10 * time.Second
	httpIdleTimeout    = 60 * time.Second
)

var (
	// ErrLastSuccessMissing reports an absent last-success marker file.
	ErrLastSuccessMissing = errors.New("last-success file missing")
	// ErrLastSuccessStale reports a last-success marker older than ready-max-age.
	ErrLastSuccessStale = errors.New("last-success older than max age")
)

// WriteLastSuccess atomically records the current UTC RFC3339 timestamp to path.
func WriteLastSuccess(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, fsio.DefaultDirMode); err != nil {
		return fmt.Errorf("mkdir last-success dir %s: %w", dir, err)
	}
	payload := []byte(time.Now().UTC().Format(time.RFC3339) + "\n")
	if err := fsio.AtomicWrite(path, payload); err != nil {
		return fmt.Errorf("write last-success: %w", err)
	}

	return nil
}

// LastSuccessAge returns how long ago the last-success marker was updated.
func LastSuccessAge(path string) (time.Duration, error) {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, fmt.Errorf("%w: %s", ErrLastSuccessMissing, path)
		}

		return 0, fmt.Errorf("stat last-success %s: %w", path, err)
	}

	return time.Since(info.ModTime()), nil
}

// Server hosts /live, /ready, /health, /metrics, and optional /debug/pprof/*.
type Server struct {
	hc              healthcheck.HealthCheck
	srv             *http.Server
	registry        *prometheus.Registry
	metrics         *Metrics
	ln              net.Listener
	lastSuccessPath string
	addr            string
	maxAge          time.Duration
	stopBgOnce      sync.Once
	enablePprof     bool
}

// NewServer constructs a Server with pprof disabled.
func NewServer(addr, lastSuccessPath, country string, maxAge time.Duration) (*Server, error) {
	return NewServerOpts(addr, lastSuccessPath, country, maxAge, false)
}

// NewServerOpts constructs a Server with optional /debug/pprof/* endpoints.
func NewServerOpts(
	addr, lastSuccessPath, country string,
	maxAge time.Duration,
	enablePprof bool,
) (*Server, error) {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector())
	reg.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	reg.MustRegister(collectors.NewBuildInfoCollector())

	m := NewMetrics(reg, country)
	hc := healthcheck.New(
		healthcheck.WithSuccessStatus(http.StatusOK),
		healthcheck.WithErrorStatus(http.StatusServiceUnavailable),
		healthcheck.WithMetricsRegistry(reg),
	)

	checkErr := hc.Add("last-success", lastSuccessPath, func(_ context.Context) error {
		age, err := LastSuccessAge(lastSuccessPath)
		if err != nil {
			return err
		}
		if age < 0 || age > maxAge {
			return fmt.Errorf("%w: %s ago (max %s)", ErrLastSuccessStale, age.Round(time.Second), maxAge)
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

	return &Server{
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

// Metrics returns the Prometheus Metrics collector owned by the server.
func (h *Server) Metrics() *Metrics {
	return h.metrics
}

// EndpointsSummary lists the mounted HTTP endpoints for startup logging.
func (h *Server) EndpointsSummary() string {
	if h.enablePprof {
		return "/live /ready /metrics /debug/pprof/"
	}

	return "/live /ready /metrics"
}

// Handler returns the underlying HTTP handler.
func (h *Server) Handler() http.Handler {
	return h.srv.Handler
}

// PreBind binds the TCP listener synchronously before background serving starts.
func (h *Server) PreBind(ctx context.Context) error {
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

// Start begins background health checking and serves HTTP requests until Shutdown.
func (h *Server) Start(ctx context.Context) error {
	if h.ln == nil {
		if err := h.PreBind(ctx); err != nil {
			return err
		}
	}
	h.hc.Start()

	return h.serve(h.ln)
}

func (h *Server) serve(ln net.Listener) error {
	err := h.srv.Serve(ln)
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}

	return nil
}

// Shutdown drains active HTTP connections and stops background health probes.
func (h *Server) Shutdown(ctx context.Context) error {
	err := h.srv.Shutdown(ctx)
	h.stopBackgroundLoop()
	if err != nil {
		return fmt.Errorf("http shutdown: %w", err)
	}

	return nil
}

func (h *Server) stopBackgroundLoop() {
	h.stopBgOnce.Do(func() {
		h.hc.Shutdown()
	})
}

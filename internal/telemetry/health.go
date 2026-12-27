package telemetry

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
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
	// ErrPprofAddress reports an unsafe or malformed profiling listener address.
	ErrPprofAddress = errors.New("--enable-pprof requires a loopback --http-addr with a numeric port")
	errCycleFailed  = errors.New("waiting for a successful cycle")
)

// ParsePprofAddr pins localhost to IPv4 loopback without consulting a resolver.
func ParsePprofAddr(addr string) (netip.AddrPort, error) {
	if len(addr) == 0 || len(addr) > len("[0000:0000:0000:0000:0000:0000:0000:0001]:65535") {
		return netip.AddrPort{}, ErrPprofAddress
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("%w: %w", ErrPprofAddress, err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("%w: %w", ErrPprofAddress, err)
	}
	if !ip.IsLoopback() || ip.Is4In6() || ip.Zone() != "" || (ip.Is4() && addr[0] == '[') {
		return netip.AddrPort{}, ErrPprofAddress
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("%w: %w", ErrPprofAddress, err)
	}

	return netip.AddrPortFrom(ip, uint16(number)), nil
}

// WriteLastSuccess checks state before staging the UTC timestamp and again immediately before rename.
func WriteLastSuccess(path string, verifyState func() error, syncFile func(*os.File) error) error {
	if verifyState != nil {
		if err := verifyState(); err != nil {
			return fmt.Errorf("before staging last-success: %w", err)
		}
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, fsio.DefaultDirMode); err != nil {
		return fmt.Errorf("mkdir last-success dir %s: %w", dir, err)
	}
	payload := []byte(time.Now().UTC().Format(time.RFC3339) + "\n")
	if err := fsio.AtomicWriteChecked(path, payload, verifyState, syncFile); err != nil {
		return fmt.Errorf("write last-success: %w", err)
	}

	return nil
}

// LastSuccessAge returns how long ago the last-success marker was updated.
func LastSuccessAge(path string) (time.Duration, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, fmt.Errorf("%w: %s", ErrLastSuccessMissing, path)
		}

		return 0, fmt.Errorf("stat last-success %s: %w", path, err)
	}

	if !info.Mode().IsRegular() {
		return 0, fmt.Errorf("%w: expected regular last-success file at %s", fsio.ErrArtifact, path)
	}

	return time.Since(info.ModTime()), nil
}

// Server hosts /live, /ready, /readyz, /health, /metrics, and optional /debug/pprof/*.
type Server struct {
	hc              healthcheck.HealthCheck
	srv             *http.Server
	registry        *prometheus.Registry
	metrics         *Metrics
	cancel          context.CancelFunc
	ln              net.Listener
	lastSuccessPath string
	addr            string
	maxAge          time.Duration
	active          sync.WaitGroup
	stopBgOnce      sync.Once
	mu              sync.Mutex
	cycleFailed     atomic.Bool
	enablePprof     bool
	stopping        bool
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
	if enablePprof {
		endpoint, err := ParsePprofAddr(addr)
		if err != nil {
			return nil, err
		}
		addr = endpoint.String()
	}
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

	srv := &http.Server{
		Addr:              addr,
		ReadHeaderTimeout: httpReadHdrTimeout,
		ReadTimeout:       httpRWTimeout,
		WriteTimeout:      httpRWTimeout,
		IdleTimeout:       httpIdleTimeout,
	}

	h := &Server{
		hc:              hc,
		srv:             srv,
		registry:        reg,
		metrics:         m,
		lastSuccessPath: lastSuccessPath,
		addr:            addr,
		maxAge:          maxAge,
		enablePprof:     enablePprof,
	}
	// A fresh marker may belong to a previous process.
	h.cycleFailed.Store(true)
	srv.Handler = h.buildHealthMux()
	if err := hc.Add("last-success", lastSuccessPath, h.checkLastSuccess); err != nil {
		h.stopBackgroundLoop()

		return nil, fmt.Errorf("register last-success check: %w", err)
	}

	return h, nil
}

// SetCycleFailed updates readiness even when the previous success marker is still fresh.
func (h *Server) SetCycleFailed(failed bool) {
	h.cycleFailed.Store(failed)
}

func (h *Server) checkLastSuccess(_ context.Context) error {
	if h.cycleFailed.Load() {
		return errCycleFailed
	}
	age, err := LastSuccessAge(h.lastSuccessPath)
	if err != nil {
		return err
	}
	if age < 0 || age > h.maxAge {
		return fmt.Errorf("%w: %s ago (max %s)", ErrLastSuccessStale, age.Round(time.Second), h.maxAge)
	}

	return nil
}

// WriteLastSuccess keeps readiness down after a failed write even if the previous marker is fresh.
func (h *Server) WriteLastSuccess(verifyState func() error, syncFile func(*os.File) error) error {
	err := WriteLastSuccess(h.lastSuccessPath, verifyState, syncFile)
	h.SetCycleFailed(err != nil)

	return err
}

func (h *Server) buildHealthMux() *http.ServeMux {
	hc, reg := h.hc, h.registry
	mux := http.NewServeMux()
	mux.HandleFunc(healthcheck.HandlerLive, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc(healthcheck.HandlerReady, hc.HandlerHealth)
	mux.HandleFunc("/readyz", hc.HandlerHealth)
	mux.HandleFunc(healthcheck.HandlerStartup, hc.HandlerHealth)
	mux.HandleFunc(healthcheck.HandlerHealthCheck, hc.HandlerHealth)
	if h.enablePprof {
		mux.HandleFunc(healthcheck.HandlerDebug, hc.HandlerPProf)
	}
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{
		Registry:          reg,
		EnableOpenMetrics: true,
	}))

	return mux
}

// Metrics returns the server's collector, or nil when the server is disabled.
func (h *Server) Metrics() *Metrics {
	if h == nil {
		return nil
	}

	return h.metrics
}

// EndpointsSummary lists the mounted HTTP endpoints for startup logging.
func (h *Server) EndpointsSummary() string {
	if h.enablePprof {
		return "/live /ready /readyz /metrics /debug/pprof/"
	}

	return "/live /ready /readyz /metrics"
}

// Handler returns the underlying HTTP handler.
func (h *Server) Handler() http.Handler {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.srv.Handler
}

// Addr returns the bound address, including the port assigned by the kernel.
func (h *Server) Addr() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ln == nil {
		return h.addr
	}

	return h.ln.Addr().String()
}

// PreBind binds the listener and starts probes before serving and shutdown can race.
func (h *Server) PreBind(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stopping {
		return http.ErrServerClosed
	}
	if h.ln != nil {
		return nil
	}
	lc := &net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", h.addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", h.addr, err)
	}
	h.ln = ln
	// The bind timeout ends before the server starts accepting requests.
	base, cancel := context.WithCancel(context.WithoutCancel(ctx))
	h.cancel = cancel
	h.srv.BaseContext = func(net.Listener) context.Context { return base }
	next := h.srv.Handler
	h.srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.begin() {
			w.WriteHeader(http.StatusServiceUnavailable)

			return
		}
		defer h.active.Done()
		next.ServeHTTP(w, r)
	})
	h.hc.Start()

	return nil
}

// Serialize admission with shutdown so Wait cannot race a new Add at zero.
func (h *Server) begin() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stopping {
		return false
	}
	h.active.Add(1)

	return true
}

// Start serves HTTP requests until Shutdown or a listener failure.
func (h *Server) Start(ctx context.Context) error {
	if err := h.PreBind(ctx); err != nil {
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}

		return err
	}
	if !h.begin() {
		return nil
	}
	defer h.active.Done()
	err := h.srv.Serve(h.ln)
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}

	return nil
}

// Shutdown waits for Serve and all active handlers before stopping health probes.
func (h *Server) Shutdown(ctx context.Context) error {
	h.mu.Lock()
	h.stopping = true
	h.mu.Unlock()
	err := h.srv.Shutdown(ctx)
	if h.cancel != nil {
		h.cancel()
	}
	if err != nil {
		err = errors.Join(err, h.srv.Close())
	}

	h.active.Wait()
	// Shutdown can win the race between PreBind and Serve taking ownership.
	if h.ln != nil {
		if closeErr := h.ln.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			err = errors.Join(err, closeErr)
		}
	}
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

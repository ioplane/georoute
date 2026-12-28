package app

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ioplane/georoute/internal/controlplane"
	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/telemetry"
)

// ControlFlags configures HTTPS, gRPC and offline key management.
type ControlFlags struct {
	HTTPAddr      string
	GRPCAddr      string
	UDSPath       string
	UDSMode       string
	StateDir      string
	Audience      string
	TLSCert       string
	TLSKey        string
	ClientCA      string
	BootstrapKeys string
	SecretsDir    string
	RecoverKeys   string
}

func (c *ControlFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&c.HTTPAddr, "control-plane-http-addr", "", "Loopback HTTPS address")
	fs.StringVar(&c.GRPCAddr, "control-plane-grpc-addr", "", "Loopback gRPC TLS address")
	fs.StringVar(&c.UDSPath, "control-plane-uds-path", "", "Absolute gRPC Unix socket path")
	c.UDSMode = "0600"
	fs.Func("control-plane-uds-mode", "Unix socket mode (0600 by default or 0660)", func(mode string) error {
		if mode != "0600" && mode != "0660" {
			return ErrInvalidStartup
		}
		c.UDSMode = mode
		return nil
	})
	fs.StringVar(&c.StateDir, "control-plane-state-dir", "", "Private state directory (0700)")
	fs.StringVar(&c.Audience, "control-plane-audience", "", "Signed request audience")
	fs.StringVar(&c.TLSCert, "control-plane-tls-cert", "", "Server certificate chain (PEM)")
	fs.StringVar(&c.TLSKey, "control-plane-tls-key", "", "Private TLS key (PEM)")
	fs.StringVar(&c.ClientCA, "control-plane-client-ca", "", "Optional CA file for mutual TLS")
	fs.StringVar(&c.BootstrapKeys, "control-plane-bootstrap-keys", "", "Initial administrator keys")
	fs.StringVar(&c.SecretsDir, "control-plane-secrets-dir", "", "Directory for staged automation secrets")
	fs.StringVar(&c.RecoverKeys, "control-plane-recover-keys", "", "Replace administrator keys offline and exit")
}

var audiencePattern = regexp.MustCompile("^[ -~]{1,253}$")

func (c *ControlFlags) enabled() bool { return c.HTTPAddr != "" || c.GRPCAddr != "" || c.UDSPath != "" }

func (f *Flags) validateControl() error {
	c := f.Control
	if c.UDSMode != "" && c.UDSMode != "0600" && c.UDSMode != "0660" {
		return ErrInvalidStartup
	}
	if !c.enabled() {
		return nil
	}
	if err := c.validateEndpoints(); err != nil {
		return err
	}
	if !audiencePattern.MatchString(c.Audience) ||
		c.StateDir == "" || strings.TrimSpace(c.Audience) == "" ||
		f.RefreshInterval <= 0 {
		return fmt.Errorf("%w: incomplete control plane configuration", ErrInvalidStartup)
	}
	if f.IOSXEAllowUnsafeNoRevert || f.Force || f.Breaker.Override {
		return fmt.Errorf("%w: control plane requires safe target settings", ErrInvalidStartup)
	}
	return nil
}

func (c *ControlFlags) validateEndpoints() error {
	for _, addr := range []string{c.HTTPAddr, c.GRPCAddr} {
		if addr == "" {
			continue
		}
		if _, err := telemetry.ParsePprofAddr(addr); err != nil {
			return fmt.Errorf("%w: control plane: %w", ErrInvalidStartup, err)
		}
		if c.TLSCert == "" || c.TLSKey == "" {
			return ErrInvalidStartup
		}
	}
	return nil
}

func (c *ControlFlags) recover() int {
	s, err := controlplane.OpenStore(c.StateDir, c.SecretsDir)
	if err == nil {
		err = errors.Join(s.RecoverAdminKeys(c.RecoverKeys), s.Close())
	}
	if err != nil {
		slog.Error("administrator recovery failed", "error", err)
		return 1
	}
	return 0
}

type controlServer interface {
	PreBind(ctx context.Context) error
	Start() error
	Shutdown(ctx context.Context) error
}

func (c *ControlFlags) network(addr string, svc *controlplane.Service, rpc bool) (controlServer, error) {
	const maxPEM = 1 << 20
	endpoint, err := telemetry.ParsePprofAddr(addr)
	if err != nil {
		return nil, fmt.Errorf("control address: %w", err)
	}
	chain, err := fsio.ReadRegularBounded(c.TLSCert, maxPEM, false)
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	key, err := fsio.ReadRegularBounded(c.TLSKey, maxPEM, true)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return nil, fmt.Errorf("TLS pair: %w", err)
	}
	var ca []byte
	if c.ClientCA != "" {
		ca, err = fsio.ReadRegularBounded(c.ClientCA, maxPEM, false)
		if err != nil || len(ca) == 0 {
			return nil, errors.Join(ErrInvalidStartup, err)
		}
	}
	var server controlServer
	if rpc {
		server, err = controlplane.NewGRPCServer(endpoint.String(), svc, pair, ca)
	} else {
		server, err = controlplane.NewServer(endpoint.String(), svc, pair, ca)
	}
	if err != nil {
		return nil, fmt.Errorf("control server: %w", err)
	}
	return server, nil
}

func (c *ControlFlags) bind(ctx context.Context, svc *controlplane.Service) ([]controlServer, error) {
	var servers []controlServer
	for i, addr := range []string{c.HTTPAddr, c.GRPCAddr} {
		if addr == "" {
			continue
		}
		srv, err := c.network(addr, svc, i == 1)
		if err != nil {
			return nil, err
		}
		servers = append(servers, srv)
	}
	if c.UDSPath != "" {
		mode := os.FileMode(0o600)
		switch c.UDSMode {
		case "", "0600":
		case "0660":
			mode = 0o660
		default:
			return nil, ErrInvalidStartup
		}
		srv, err := controlplane.NewUDSGRPCServer(c.UDSPath, mode, svc)
		if err != nil {
			return nil, fmt.Errorf("control socket: %w", err)
		}
		servers = append(servers, srv)
	}
	for i, srv := range servers {
		if err := srv.PreBind(ctx); err != nil {
			return nil, errors.Join(err, shutdownControl(ctx, servers[:i]))
		}
	}
	return servers, nil
}

func shutdownControl(ctx context.Context, servers []controlServer) error {
	var result error
	for _, srv := range servers {
		result = errors.Join(result, srv.Shutdown(ctx))
	}
	return result
}

type runtimeControl struct {
	logger   *slog.Logger
	health   *telemetry.Server
	metrics  *telemetry.Metrics
	stop     context.CancelFunc
	interval time.Duration
}

func serveCycles(ctx context.Context, stop context.CancelFunc, f Flags, version string, work func(context.Context),
	logger *slog.Logger, hs *telemetry.Server, m *telemetry.Metrics, ok, rollback *atomic.Bool,
) error {
	if !f.Control.enabled() {
		return runCycles(ctx, stop, f.RefreshInterval, work, logger, hs, m)
	}
	runtime := runtimeControl{logger, hs, m, stop, f.RefreshInterval}
	d := newDaemonControl(ctx, &f)
	d.halt = stop
	f.control = d
	d.work = func(parent context.Context, dry bool) {
		cfg := f
		cfg.DryRun = dry
		buildCycleWork(cfg, version, logger, hs, m, ok, func() { rollback.Store(true); stop() })(parent)
	}
	err := runtime.start(ctx, f.Control, d)
	if err != nil && hs != nil {
		return errors.Join(err, shutdownHealthServer(ctx, hs))
	}
	return err
}

func (r runtimeControl) start(ctx context.Context, c ControlFlags, d *daemonControl) (result error) {
	store, err := controlplane.OpenStore(c.StateDir, c.SecretsDir)
	if err != nil {
		return fmt.Errorf("open control store: %w", err)
	}
	defer func() { result = errors.Join(result, store.Close()) }()
	if _, err = store.BootstrapKeys(c.BootstrapKeys); err != nil {
		return fmt.Errorf("bootstrap: %w", err)
	}
	if err = d.restore(ctx); err != nil {
		return err
	}
	hooks := controlplane.Hooks{
		Logger: r.logger, AttachTrace: telemetry.ContextWithTraceFlags,
		OnAuthFailure: r.metrics.ObserveControlPlaneAuthFailure,
	}
	a := controlplane.Authenticator{Store: store, Audience: c.Audience}
	svc, err := controlplane.NewService(ctx, a, d, c.StateDir, hooks)
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	servers, err := c.bind(ctx, svc)
	if err != nil {
		return err
	}
	done := make(chan error, len(servers))
	for _, server := range servers {
		go func() { done <- server.Start(); r.stop() }()
	}
	err = runCycles(ctx, r.stop, r.interval, d.scheduled, r.logger, r.health, r.metrics)
	r.stop()
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	err = errors.Join(err, shutdownControl(shutdown, servers))
	for range servers {
		err = errors.Join(err, <-done)
	}
	d.wg.Wait()
	return errors.Join(err, d.failed)
}

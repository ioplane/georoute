package app

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ioplane/georoute/internal/controlplane"
	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/telemetry"
)

// ControlFlags configures HTTPS and offline key management.
type ControlFlags struct {
	HTTPAddr      string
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

func (f *Flags) validateControl() error {
	c := f.Control
	if c.HTTPAddr == "" {
		return nil
	}
	if _, err := telemetry.ParsePprofAddr(c.HTTPAddr); err != nil {
		return fmt.Errorf("%w: control plane: %w", ErrInvalidStartup, err)
	}
	if !audiencePattern.MatchString(c.Audience) ||
		c.StateDir == "" || strings.TrimSpace(c.Audience) == "" || c.TLSCert == "" || c.TLSKey == "" ||
		f.RefreshInterval <= 0 {
		return fmt.Errorf("%w: incomplete control plane configuration", ErrInvalidStartup)
	}
	if f.IOSXEAllowUnsafeNoRevert || f.Force || f.Breaker.Override {
		return fmt.Errorf("%w: control plane requires safe target settings", ErrInvalidStartup)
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

func (c *ControlFlags) bind(ctx context.Context, s *controlplane.Service) (*controlplane.Server, error) {
	const maxPEM = 1 << 20
	addr, err := telemetry.ParsePprofAddr(c.HTTPAddr)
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
	server, err := controlplane.NewServer(addr.String(), s, pair, ca)
	if err != nil {
		return nil, fmt.Errorf("control server: %w", err)
	}
	if err = server.PreBind(ctx); err != nil {
		return nil, fmt.Errorf("control bind: %w", err)
	}
	return server, nil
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
	if f.Control.HTTPAddr == "" {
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
		Logger: r.logger, AttachTrace: telemetry.ContextWithTrace,
		OnAuthFailure: r.metrics.ObserveControlPlaneAuthFailure,
	}
	a := controlplane.Authenticator{Store: store, Audience: c.Audience}
	svc, err := controlplane.NewService(ctx, a, d, c.StateDir, hooks)
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	server, err := c.bind(ctx, svc)
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- server.Start(); r.stop() }()
	err = runCycles(ctx, r.stop, r.interval, d.scheduled, r.logger, r.health, r.metrics)
	r.stop()
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	err = errors.Join(err, server.Shutdown(shutdown), <-done)
	d.wg.Wait()
	return errors.Join(err, d.failed)
}

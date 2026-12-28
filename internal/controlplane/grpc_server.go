package controlplane

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/ioplane/georoute/internal/controlplane/auth"
)

const maxResponse = 32 << 20

// GRPCServer owns a single TLS or peer-authenticated Unix listener.
type GRPCServer struct {
	server *grpc.Server
	svc    *Service
	ln     net.Listener
	addr   string
	active sync.WaitGroup
	mode   os.FileMode
}

// NewGRPCServer configures a TLS 1.3 server with optional client certificates.
func NewGRPCServer(addr string, svc *Service, cert tls.Certificate, ca []byte) (*GRPCServer, error) {
	cfg, err := auth.NewServerTLSConfig(cert, ca)
	if err != nil {
		return nil, fmt.Errorf("gRPC TLS: %w", err)
	}
	if len(cert.Certificate) == 0 || cert.PrivateKey == nil || svc == nil {
		return nil, problem(auth.ReasonUnavailable)
	}
	return newRPC(addr, svc, 0, grpc.Creds(credentials.NewTLS(cfg))), nil
}

// NewUDSGRPCServer requires peer credentials in addition to request signatures.
func NewUDSGRPCServer(path string, mode os.FileMode, svc *Service) (*GRPCServer, error) {
	if mode == 0 {
		mode = 0o600
	}
	if svc == nil || !peerSupported || (mode != 0o600 && mode != 0o660) ||
		!filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, problem(auth.ReasonInvalidArgument)
	}
	return newRPC(path, svc, mode), nil
}

func newRPC(addr string, svc *Service, mode os.FileMode, opts ...grpc.ServerOption) *GRPCServer {
	s := &GRPCServer{addr: addr, svc: svc, mode: mode}
	opts = append(opts, grpc.ForceServerCodecV2(rawCodec{}), grpc.UnknownServiceHandler(s.handle),
		grpc.MaxRecvMsgSize(auth.MaxBodyBytes), grpc.MaxSendMsgSize(maxResponse),
		grpc.MaxHeaderListSize(auth.MaxHeaderBlockBytes), grpc.ConnectionTimeout(readTimeout))
	s.server = grpc.NewServer(opts...)
	return s
}

// PreBind reserves the endpoint before any transport starts.
func (s *GRPCServer) PreBind(ctx context.Context) error {
	if s.ln != nil {
		return problem(auth.ReasonAlreadyExists)
	}
	var cfg net.ListenConfig
	var ln net.Listener
	var err error
	if s.mode == 0 {
		ln, err = cfg.Listen(ctx, "tcp", s.addr)
	} else {
		ln, err = s.bindUnix(ctx)
	}
	if err != nil {
		return fmt.Errorf("listen gRPC: %w", err)
	}
	s.ln = &boundedListener{ln, make(chan struct{}, maxConnections)}
	return nil
}

// Addr returns the reserved endpoint.
func (s *GRPCServer) Addr() string { return s.ln.Addr().String() }

// Start serves until shutdown.
func (s *GRPCServer) Start() error {
	if s.ln == nil {
		return problem(auth.ReasonUnavailable)
	}
	if err := s.server.Serve(s.ln); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
		return fmt.Errorf("serve gRPC: %w", err)
	}
	return nil
}

// Shutdown drains unary calls and interrupts remaining streams at the deadline.
func (s *GRPCServer) Shutdown(ctx context.Context) error {
	done := make(chan struct{})
	go func() { s.server.GracefulStop(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		s.server.Stop()
		<-done
	}
	s.active.Wait()
	if s.ln != nil {
		if err := s.ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			return fmt.Errorf("close gRPC: %w", err)
		}
	}
	return nil
}

func prepareSocket(ctx context.Context, path string) error {
	parent := filepath.Dir(path)
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil || resolved != parent {
		return errors.Join(problem(auth.ReasonInvalidArgument), err)
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return errors.Join(problem(auth.ReasonAlreadyExists), err)
	}
	d := net.Dialer{Timeout: readTimeout}
	c, err := d.DialContext(ctx, "unix", path)
	if err == nil {
		return errors.Join(problem(auth.ReasonAlreadyExists), c.Close())
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("probe socket: %w", err)
	}
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, current) {
		return errors.Join(problem(auth.ReasonAlreadyExists), err)
	}
	if err = os.Remove(path); err != nil {
		return fmt.Errorf("remove stale socket: %w", err)
	}
	return nil
}

func (s *GRPCServer) bindUnix(ctx context.Context) (net.Listener, error) {
	if err := prepareSocket(ctx, s.addr); err != nil {
		return nil, err
	}
	var cfg net.ListenConfig
	ln, err := cfg.Listen(ctx, "unix", s.addr)
	if err != nil {
		return nil, fmt.Errorf("bind socket: %w", err)
	}
	socket, ok := ln.(*net.UnixListener)
	if !ok {
		return nil, errors.Join(problem(auth.ReasonUnavailable), ln.Close())
	}
	socket.SetUnlinkOnClose(false)
	info, err := os.Lstat(s.addr)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return nil, errors.Join(problem(auth.ReasonUnavailable), err, ln.Close())
	}
	peer := &peerListener{Listener: ln, info: info}
	if err = os.Chmod(s.addr, s.mode); err != nil {
		return nil, errors.Join(err, peer.Close())
	}
	return peer, nil
}

type peerListener struct {
	net.Listener

	info os.FileInfo
}

// Never unlink a replacement that took the original socket's name.
func (l *peerListener) Close() error {
	path := l.Addr().String()
	err := l.Listener.Close()
	if err != nil {
		return fmt.Errorf("close Unix listener: %w", err)
	}
	current, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("check Unix socket: %w", err)
	}
	if os.SameFile(current, l.info) {
		if err = os.Remove(path); err != nil {
			return fmt.Errorf("unlink socket: %w", err)
		}
	}
	return nil
}

func (l *peerListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, fmt.Errorf("accept Unix: %w", err)
		}
		if localPeer(c) {
			return c, nil
		}
		if err = c.Close(); err != nil {
			return nil, fmt.Errorf("close rejected peer: %w", err)
		}
	}
}

func localPeer(c net.Conn) bool {
	u, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return false
	}
	allowed := false
	err = raw.Control(func(fd uintptr) { allowed = peerMatches(int(fd), os.Geteuid()) })
	return err == nil && allowed
}

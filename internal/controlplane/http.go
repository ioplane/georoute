package controlplane

import (
	"context"
	"crypto/tls"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ioplane/georoute/internal/controlplane/auth"
)

const (
	readTimeout    = 10 * time.Second
	unaryTimeout   = 30 * time.Second
	maxConnections = 128
	jsonType       = "application/json"
	problemType    = "application/problem+json"
)

// Server owns the dedicated HTTPS listener.
type Server struct {
	server   *http.Server
	listener net.Listener
	active   sync.WaitGroup
}

// NewServer configures TLS and the transport limits.
func NewServer(addr string, svc *Service, cert tls.Certificate, ca []byte) (*Server, error) {
	cfg, err := auth.NewServerTLSConfig(cert, ca)
	if err != nil {
		return nil, fmt.Errorf("server TLS: %w", err)
	}
	if len(cert.Certificate) == 0 || cert.PrivateKey == nil || svc == nil {
		return nil, problem(auth.ReasonUnavailable)
	}
	srv := &Server{server: &http.Server{
		Addr: addr, TLSConfig: cfg,
		ReadTimeout: readTimeout, ReadHeaderTimeout: readTimeout, WriteTimeout: readTimeout + unaryTimeout,
		MaxHeaderBytes: auth.MaxHeaderBlockBytes,
	}}
	srv.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		svc.serve(w, r, &srv.active)
	})
	return srv, nil
}

// PreBind reserves the address before startup.
func (s *Server) PreBind(ctx context.Context) error {
	if s.listener != nil {
		return problem(auth.ReasonAlreadyExists)
	}
	var config net.ListenConfig
	ln, err := config.Listen(ctx, "tcp", s.server.Addr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	s.listener = &boundedListener{ln, make(chan struct{}, maxConnections)}
	return nil
}

// Addr returns the bound address.
func (s *Server) Addr() string { return s.listener.Addr().String() }

// Start serves HTTPS until shutdown.
func (s *Server) Start() error {
	if s.listener == nil {
		return problem(auth.ReasonUnavailable)
	}
	err := s.server.ServeTLS(s.listener, "", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return fmt.Errorf("serve HTTPS: %w", err)
}

// Shutdown drains requests and closes the listener.
func (s *Server) Shutdown(ctx context.Context) error {
	if err := s.server.Shutdown(ctx); err != nil {
		closeErr := s.server.Close()
		s.active.Wait()
		return errors.Join(err, closeErr)
	}
	s.active.Wait()
	if s.listener != nil {
		if err := s.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			return fmt.Errorf("close listener: %w", err)
		}
	}
	return nil
}

type boundedListener struct {
	net.Listener

	slots chan struct{}
}

type boundedConn struct {
	net.Conn

	release func()
}

func (l *boundedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, fmt.Errorf("accept: %w", err)
		}
		select {
		case l.slots <- struct{}{}:
			return &boundedConn{c, sync.OnceFunc(func() { <-l.slots })}, nil
		default:
			if err = c.Close(); err != nil {
				return nil, fmt.Errorf("reject connection: %w", err)
			}
		}
	}
}

func (c *boundedConn) Close() error {
	defer c.release()
	if err := c.Conn.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	return nil
}

func readBody(r *http.Request) ([]byte, error) {
	if r.Header.Values("Content-Encoding") != nil {
		return nil, problem(auth.ReasonContentEncodingForbidden)
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, auth.MaxBodyBytes+1))
	if err != nil {
		return nil, invalid("body", auth.ViolationInvalidFormat)
	}
	if len(b) > auth.MaxBodyBytes {
		return nil, problem(auth.ReasonPayloadTooLarge)
	}
	if len(b) == 0 {
		return b, nil
	}
	if r.Method == http.MethodGet {
		return nil, invalid("body", auth.ViolationForbidden)
	}
	kind, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || kind != jsonType || len(r.Header.Values("Content-Type")) != 1 ||
		len(params) > 1 || len(params) == 1 && !strings.EqualFold(params["charset"], "utf-8") {
		return nil, problem(auth.ReasonUnsupportedMediaType)
	}
	return b, nil
}

func httpResponse(op auth.Operation, value any) (any, string) {
	switch v := value.(type) {
	case Run:
		if op == auth.OpStartRun {
			return value, "/v1/runs/" + v.RunID
		}
	case BreakerOverride:
		if op == auth.OpRequestBreakerOverride {
			return value, "/v1/breaker/overrides/" + v.RequestID
		}
	case auth.KeyRecord:
		filterKeyExpiry(&v)
		value = v
		if op == auth.OpRequestKey {
			return value, "/v1/key-requests/" + v.RequestID
		}
	case page[auth.KeyRecord]:
		for i := range v.Items {
			filterKeyExpiry(&v.Items[i])
		}
	}
	return value, ""
}

func seconds(t time.Time) ([]byte, error) {
	b, err := json.Marshal(t.UTC().Truncate(time.Second))
	if err != nil {
		return nil, fmt.Errorf("timestamp: %w", err)
	}
	return b, nil
}

func responseEncoder(op auth.Operation, id string) Encode {
	return func(v any, err error) (auth.StoredResponse, error) {
		res := auth.StoredResponse{Status: http.StatusOK, ContentType: jsonType}
		if err != nil {
			e := *failure(err)
			if e.Detail == "" {
				e.Detail = string(e.Reason)
			}
			if e.HTTPStatus() == http.StatusBadRequest && len(e.Violations) == 0 {
				e.Violations = []auth.FieldViolation{{
					Field: "request", Code: auth.ViolationInvalidValue,
					Message: "invalid request",
				}}
			}
			v = e.Problem(id)
			res.Status, res.ContentType = e.HTTPStatus(), problemType
		} else if v, res.Location = httpResponse(op, v); res.Location != "" {
			res.Status = http.StatusAccepted
		}
		res.Body, err = json.Marshal(v, json.WithMarshalers(json.MarshalFunc(seconds)))
		if err != nil {
			return auth.StoredResponse{}, fmt.Errorf("encode response: %w", err)
		}
		return res, nil
	}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var active sync.WaitGroup
	defer active.Wait()
	s.serve(w, r, &active)
}

func (s *Service) serve(w http.ResponseWriter, r *http.Request, active *sync.WaitGroup) {
	id := uuid.NewString()
	v, args, ok := matchRoute(r)
	encode := responseEncoder(v.op, id)
	body, err := readBody(r)
	if !ok {
		err = problem(auth.ReasonNotFound)
	}
	ctx, logger := s.hooks.trace(r.Context(), r.Header.Get("Traceparent"))
	ctx, cancel := context.WithTimeout(ctx, unaryTimeout)
	defer cancel()
	var res auth.StoredResponse
	if err != nil {
		res, err = encode(nil, err)
	} else {
		req := auth.AuthRequest{
			Headers: r.Header, WireProtocol: auth.WireProtocolHTTPJSON, Operation: v.op,
			SignedOperation: r.Method + " " + r.RequestURI, RequestID: id, Body: body,
		}
		query := r.URL.RawQuery
		res, err = s.unary(ctx, active, req, func() (Input, error) { return v.decode(query, args, body) }, encode)
	}
	if err != nil || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		res, err = encode(nil, errors.Join(err, ctx.Err()))
		if err != nil {
			logger.ErrorContext(ctx, "response encoding failed")
			return
		}
	}
	logger.InfoContext(ctx, "control request", "operation", v.op, "request_id", id, "status", res.Status)
	w.Header().Set("Content-Type", res.ContentType)
	if res.Location != "" {
		w.Header().Set("Location", res.Location)
	}
	if res.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Georoute-Signature realm="georoute"`)
	}
	w.WriteHeader(res.Status)
	if _, err = w.Write(res.Body); err != nil {
		logger.ErrorContext(ctx, "response write failed", "request_id", id)
	}
}

type unaryResult struct {
	err      error
	response auth.StoredResponse
}

func (s *Service) unary(ctx context.Context, active *sync.WaitGroup, req auth.AuthRequest,
	decode Decode, encode Encode,
) (auth.StoredResponse, error) {
	done := make(chan unaryResult, 1)
	active.Go(func() {
		res, err := s.Execute(ctx, req, decode, encode)
		done <- unaryResult{response: res, err: err}
	})
	select {
	case result := <-done:
		return result.response, result.err
	case <-ctx.Done():
		return encode(nil, ctx.Err())
	}
}

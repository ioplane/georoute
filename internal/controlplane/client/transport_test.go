package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	pb "github.com/ioplane/georoute/api/gen/georoute/v1"
)

const trace = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"

func identity() Identity {
	return Identity{Principal: "alice", KeyID: "lab", Audience: "test", Master: make(SecretKey, 32)}
}

func exercise(t *testing.T, c *Client) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	_, err := c.Health(ctx)
	check(t, err)
	_, err = c.Status(ctx, "NO")
	check(t, err)
	_, err = c.WhoAmI(ctx)
	check(t, err)
	_, err = c.StartRun(ctx, RunRequest{Country: "NO", Target: "file", Reason: "check"}, idemID)
	check(t, err)
	_, err = c.GetRun(ctx, idemID)
	check(t, err)
	_, err = c.Prefixes(ctx, PrefixQuery{Country: "NO", Family: "all", Limit: 10})
	check(t, err)
	_, err = c.BreakerList(ctx, "NO", "file")
	check(t, err)
	_, err = c.BreakerShow(ctx, "NO/file/default/ipv4/aggregate")
	check(t, err)
	_, err = c.TargetsList(ctx)
	check(t, err)
	_, err = c.TargetsShow(ctx, "file")
	check(t, err)
}

func verifyHeaders(t *testing.T, op string, body []byte, get func(string) string) {
	t.Helper()
	key := get("idempotency-key")
	if (strings.HasSuffix(op, "StartRun") || op == "POST /v1/runs") != (key == idemID) || get("traceparent") != trace {
		t.Error(op)
	}
	id := identity()
	msg, err := id.canonical(op, body, key, macScheme, get("x-georoute-nonce"), get("x-georoute-timestamp"))
	salt, e := hex.DecodeString(get("x-georoute-salt"))
	want, signErr := id.Master.mac(salt, msg)
	if err != nil || e != nil || signErr != nil || len(salt) != 16 || hex.EncodeToString(want) != get("x-georoute-signature") {
		t.Error(op)
	}
}

func certificates(t *testing.T) (*tls.Config, []byte, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	check(t, err)
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	raw, err := x509.MarshalPKCS8PrivateKey(priv)
	check(t, err)
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
	cfg, err := tlsConfig("127.0.0.1", cert, cert, key)
	check(t, err)
	cfg.ClientCAs = cfg.RootCAs
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	return cfg, cert, key
}

func TestHTTP(t *testing.T) {
	defer goleak.VerifyNone(t)
	cfg, cert, key := certificates(t)
	var calls atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		b, err := io.ReadAll(r.Body)
		if err != nil || r.TLS.Version != tls.VersionTLS13 {
			t.Error(err)
		}
		verifyHeaders(t, r.Method+" "+r.RequestURI, b, r.Header.Get)
		switch n {
		case 11:
			http.Redirect(w, r, "/v1/status", http.StatusTemporaryRedirect)
			return
		case 12:
			w.Header().Set("Content-Encoding", "gzip")
		case 13:
			_, err = w.Write([]byte{0xff})
			if err != nil {
				t.Error(err)
			}
			return
		case 14:
			w.Header().Set("Content-Length", "33554433")
		}
		data := `{"items":[]}`
		switch r.URL.Path {
		case "/v1/health":
			data = `{"live":true,"ready":false,"checked_at":"2026-12-28T12:00:00Z"}`
		case "/v1/auth/whoami":
			data = `{"principal":"alice","roles":["viewer"],"key_id":"key","auth_scheme":"hkdf-hmac-sha256","audience":"test"}`
		case "/v1/prefixes":
			data = `{"items":[{"prefix":"192.0.2.0/24","family":"ipv4","policy":"201"}],"next_cursor":"","run_id":"` + idemID + `"}`
		case "/v1/breaker/baselines/NO/file/default/ipv4/aggregate":
			data = `{"key":{"country":"NO","target":"file","instance":"default","family":"ipv4","policy":"aggregate"},"thresholds":{"max_drop_ratio":"1/2","max_baseline_age_seconds":0}}`
		case "/v1/targets/file":
			data = `{"country":"NO","target":"file","instance":"default","mode":"render"}`
		case "/v1/targets":
			data = `{"items":[{"country":"NO","target":"file","instance":"default","mode":"render"}]}`
		case "/v1/status":
			data = `{"items":[{"country":"NO","ready":false,"ipv4_prefixes":0,"ipv6_prefixes":0,"targets":[]}]}`

		case "/v1/runs", "/v1/runs/" + idemID:
			data = `{"country":"NO","target":"file","dry_run":false,"accepted_at":"2026-12-28T12:00:00Z","state":"accepted","run_id":"` + idemID + `"}`
		}
		if _, err = w.Write([]byte(data)); err != nil {
			t.Error(err)
		}
	}))
	srv.TLS = cfg
	srv.StartTLS()
	defer srv.Close()
	c, err := New(t.Context(), srv.URL, trace, identity(), cert, cert, key)
	check(t, err)
	defer func() { check(t, c.Close()) }()
	exercise(t, c)
	for range 4 {
		if _, err = c.Health(t.Context()); err == nil {
			t.Fatal("invalid HTTP response accepted")
		}
	}
	if calls.Load() != 14 {
		t.Fatal("redirect followed")
	}
}

type serverCodec struct{ rawCodec }

func (serverCodec) Unmarshal(data mem.BufferSlice, v any) error {
	b, ok := v.(*[]byte)
	if !ok {
		return ErrInput
	}
	*b = data.Materialize()
	return nil
}

func handler(t *testing.T) grpc.StreamHandler {
	t.Helper()
	return func(_ any, stream grpc.ServerStream) error {
		var body []byte
		if err := stream.RecvMsg(&body); err != nil {
			return err
		}
		method, ok := grpc.MethodFromServerStream(stream)
		if !ok {
			return ErrInput
		}
		md, ok := metadata.FromIncomingContext(stream.Context())
		if !ok {
			return ErrInput
		}
		verifyHeaders(t, "POST "+method, body, func(k string) string { return strings.Join(md.Get(k), ",") })
		var out proto.Message
		switch method {
		case pb.ControlPlaneService_StartRun_FullMethodName, pb.ControlPlaneService_GetRun_FullMethodName:
			out = &pb.StartRunResponse{Run: &pb.Run{RunId: idemID, State: pb.RunState_RUN_STATE_SUCCEEDED}}
		case pb.ControlPlaneService_GetTarget_FullMethodName:
			out = &pb.GetTargetResponse{Target: &pb.Target{}}
		case pb.ControlPlaneService_GetBreakerBaseline_FullMethodName:
			out = &pb.GetBreakerBaselineResponse{Baseline: &pb.BreakerBaseline{}}
		case pb.ControlPlaneService_GetPrincipal_FullMethodName:
			out = &pb.GetPrincipalResponse{Roles: []pb.Role{pb.Role_ROLE_VIEWER}}
		default:
			out = &pb.GetHealthResponse{}
		}
		b, err := proto.Marshal(out)
		if err != nil {
			return err
		}
		return stream.SendMsg(b)
	}
}

func TestRPC(t *testing.T) {
	defer goleak.VerifyNone(t)
	for _, network := range []string{"tcp", "unix"} {
		t.Run(network, func(t *testing.T) {
			addr := "127.0.0.1:0"
			cfg, cert, key := certificates(t)
			options := []grpc.ServerOption{grpc.UnknownServiceHandler(handler(t)), grpc.ForceServerCodecV2(serverCodec{})}
			if network == "unix" {
				addr = filepath.Join(t.TempDir(), "sock")
			} else {
				options = append(options, grpc.Creds(credentials.NewTLS(cfg)))
			}
			l, err := new(net.ListenConfig).Listen(t.Context(), network, addr)
			check(t, err)
			endpoint := "grpcs://" + l.Addr().String()
			if network == "unix" {
				endpoint = "unix://" + addr
				check(t, os.Chmod(addr, 0o700))
				if checkSocket(addr) == nil {
					t.Fatal("wide socket")
				}
				check(t, os.Chmod(addr, 0o600))
				check(t, os.Symlink(addr, addr+".link"))
				if checkSocket(addr+".link") == nil {
					t.Fatal("symlink")
				}
			}
			srv := grpc.NewServer(options...)
			defer srv.Stop()
			go func() {
				if e := srv.Serve(l); e != nil && !errors.Is(e, grpc.ErrServerStopped) {
					t.Error(e)
				}
			}()
			c, err := New(t.Context(), endpoint, trace, identity(), cert, cert, key)
			check(t, err)
			defer func() { check(t, c.Close()) }()
			exercise(t, c)
		})
	}
}

func TestErrors(t *testing.T) {
	for code, want := range map[int]int{400: 2, 401: 3, 403: 3, 404: 4, 409: 4, 412: 4, 422: 2, 408: 5, 504: 5, 500: 1} {
		_, err := decodeHTTP(code, []byte(`{"reason":"TEST","detail":"message"}`), nil)
		if f := Classify(err); f.Code != want || f.Reason != "TEST" {
			t.Fatal(f)
		}
	}
	for code, want := range map[codes.Code]int{
		codes.InvalidArgument: 2, codes.OutOfRange: 2, codes.PermissionDenied: 3,
		codes.Unauthenticated: 3, codes.NotFound: 4, codes.AlreadyExists: 4, codes.Aborted: 4, codes.FailedPrecondition: 4,
		codes.Canceled: 5, codes.DeadlineExceeded: 5, codes.Unknown: 1,
	} {
		s, err := status.New(code, "denied").WithDetails(&pb.ErrorDetail{Reason: pb.ErrorReason_ERROR_REASON_BREAKER_BLOCKED})
		check(t, err)
		if f := Classify(rpcFailure(s.Err())); f.Code != want || f.Reason != "BREAKER_BLOCKED" {
			t.Fatal(f)
		}
	}
	for _, ep := range []string{"http://127.0.0.1", "grpc://127.0.0.1", "https://user@127.0.0.1", "unix://rel", "https://127.0.0.1/path", "unix:///missing", "https://127.0.0.1"} {
		if _, err := New(t.Context(), ep, "", identity(), nil, nil, nil); Classify(err).Code != Input {
			t.Fatal(ep, err)
		}
	}
	if Classify(nil).Code != 0 || Classify(context.Canceled).Code != 5 || Classify(ErrResponse).Code != 1 {
		t.Fatal("mapping")
	}
}

type refusingAgent struct{ agent.Agent }

func (refusingAgent) Sign(ssh.PublicKey, []byte) (*ssh.Signature, error) { return nil, ErrAuth }
func TestAgentRefusal(t *testing.T) {
	defer goleak.VerifyNone(t)
	a := refusingAgent{agent.NewKeyring()}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	check(t, a.Add(agent.AddedKey{PrivateKey: key}))
	public, err := ssh.NewPublicKey(pub)
	check(t, err)
	path := filepath.Join(t.TempDir(), "agent")
	t.Setenv("SSH_AUTH_SOCK", path)
	l, err := new(net.ListenConfig).Listen(t.Context(), "unix", path)
	check(t, err)
	defer l.Close()
	go func() {
		conn, e := l.Accept()
		if e != nil {
			t.Error(e)
			return
		}
		defer conn.Close()
		if e = agent.ServeAgent(a, conn); e != nil && !errors.Is(e, io.EOF) {
			t.Error(e)
		}
	}()
	id := Identity{
		Fingerprint: ssh.FingerprintSHA256(public), Prompt: func(context.Context) ([]byte, error) { return nil, ErrAuth },
		ReadIdentity: func() ([]byte, error) { t.Error("fallback"); return nil, ErrInput },
	}
	if _, err = (&signer{Identity: id}).sign(t.Context(), nil); Classify(err).Code != Denied {
		t.Fatal(err)
	}
}

func TestInvalidRequests(t *testing.T) {
	ctx := t.Context()
	c := new(Client)
	if _, err := c.StartRun(ctx, RunRequest{}, "bad"); !errors.Is(err, ErrInput) {
		t.Fatal(err)
	}
	if _, err := c.GetRun(ctx, "../"); !errors.Is(err, ErrResponse) {
		t.Fatal(err)
	}
	if _, err := c.TargetsShow(ctx, "FRR"); !errors.Is(err, ErrInput) {
		t.Fatal(err)
	}
	for _, v := range []string{"NO", "NO/file/default/IPV4/aggregate", "NO/file/default/ipv6/AGGREGATE"} {
		if _, err := c.BreakerShow(ctx, v); !errors.Is(err, ErrInput) {
			t.Fatal(err)
		}
	}
	if query("country", "") != "" {
		t.Fatal("empty query")
	}
	if _, err := rpcResult(&pb.GetRunResponse{}); err == nil {
		t.Fatal("missing run")
	}
	if _, err := decodeHTTP(200, []byte("null"), &pb.GetHealthResponse{}); err == nil {
		t.Fatal("null")
	}
	if _, err := decodeHTTP(500, nil, &pb.GetHealthResponse{}); err == nil || err.Error() == "" {
		t.Fatal(err)
	}
	if _, err := New(t.Context(), "https://127.0.0.1", "bad", identity(), nil, nil, nil); err == nil {
		t.Fatal("trace")
	}
	for _, b := range [][]byte{[]byte("bad"), []byte("-----BEGIN CERTIFICATE-----"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("bad")})} {
		if _, err := tlsConfig("test", b, nil, nil); err == nil {
			t.Fatal("bad CA")
		}
	}
	t.Setenv("SSH_AUTH_SOCK", filepath.Join(t.TempDir(), "missing"))
	for _, id := range []Identity{{}, {Master: SecretKey{1}}, {ReadIdentity: func() ([]byte, error) { return nil, ErrInput }, Prompt: func(context.Context) ([]byte, error) { return nil, ErrAuth }}} {
		if _, err := (&signer{Identity: id}).headers(ctx, "GET /", nil, "", ""); err == nil {
			t.Fatal("missing key")
		}
	}
	if validHeader(nil) || validHeader(pem.EncodeToMemory(&pem.Block{Type: "BAD"})) {
		t.Fatal("bad PEM")
	}
	codec := rawCodec{}
	if _, err := codec.Marshal(nil); err == nil {
		t.Fatal("wrong type")
	}
	if codec.Unmarshal(nil, nil) == nil || codec.Unmarshal(mem.BufferSlice{mem.SliceBuffer{0xff}}, &pb.GetRunResponse{}) == nil {
		t.Fatal("bad proto")
	}
}

func TestHTTPResponseValidation(t *testing.T) {
	const baseline = `{"key":{"country":"NO","target":"file","instance":"default","family":"ipv4","policy":"aggregate"},
 "thresholds":{"max_drop_ratio":"1/2","max_baseline_age_seconds":0},
 "last_decision":{"allowed":false,"overridden":false,"reason":"cold_start","decided_at":"2026-12-28T12:00:00Z",
 "candidate_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}`
	out := &pb.ListBreakerBaselinesResponse{}
	page := `{"items":[` + baseline + `]}`
	if _, err := decodeHTTP(200, []byte(page), out); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Replace(page, "cold_start", "unknown", 1), strings.Replace(page, "1/2", "1/0", 1), strings.Replace(page, "false", "null", 1)} {
		if _, err := decodeHTTP(200, []byte(bad), out); !errors.Is(err, ErrResponse) {
			t.Fatal(err)
		}
	}
}

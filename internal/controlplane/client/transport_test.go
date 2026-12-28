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
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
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
	"google.golang.org/protobuf/types/known/timestamppb"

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
	mutation := strings.HasPrefix(op, "POST /v1/")
	for _, name := range []string{"StartRun", "RequestKey", "ApproveKey", "RevokeKey", "RequestBreakerOverride", "ApproveBreakerOverride"} {
		mutation = mutation || strings.HasSuffix(op, "/"+name)
	}
	if mutation != (key == idemID) || !mutation && key != "" || get("traceparent") != trace {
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
		stamp := timestamppb.New(time.Unix(1700000000, 0))
		k := &pb.Key{KeyId: "key", Principal: "alice", Role: pb.Role_ROLE_VIEWER, AuthScheme: pb.AuthScheme_AUTH_SCHEME_HKDF_HMAC_SHA256, State: pb.KeyState_KEY_STATE_ACTIVE, CreatedAt: stamp}
		bk, err := parseBreakerKey("NO/file/default/ipv4/aggregate")
		if err != nil {
			return err
		}
		override := &pb.BreakerOverride{Key: bk, RequestId: idemID, State: pb.OverrideState_OVERRIDE_STATE_PENDING, CandidateSha256: strings.Repeat("a", 64), RequestedBy: "alice", RequestReason: "Review", RequestedAt: stamp, ExpiresAt: stamp}
		switch method {
		case pb.ControlPlaneService_WatchEvents_FullMethodName:
			return serveWatch(stream, body)
		case pb.ControlPlaneService_RequestKey_FullMethodName:
			out = &pb.RequestKeyResponse{Key: k}
		case pb.ControlPlaneService_ApproveKey_FullMethodName:
			out = &pb.ApproveKeyResponse{Key: k}
		case pb.ControlPlaneService_RevokeKey_FullMethodName:
			out = &pb.RevokeKeyResponse{Key: k}
		case pb.ControlPlaneService_ListKeys_FullMethodName:
			out = &pb.ListKeysResponse{Items: []*pb.Key{k}}
		case pb.ControlPlaneService_RequestBreakerOverride_FullMethodName:
			out = &pb.RequestBreakerOverrideResponse{Override: override}
		case pb.ControlPlaneService_ApproveBreakerOverride_FullMethodName:
			out = &pb.ApproveBreakerOverrideResponse{Override: override}
		case pb.ControlPlaneService_ListAuditRecords_FullMethodName:
			out = &pb.ListAuditRecordsResponse{NextCursor: "next", Items: []*pb.AuditRecord{{RecordId: idemID, RequestId: idemID, RecordedAt: stamp, Actor: "alice", KeyId: "key", Action: "run", Operation: "georoute.v1.ControlPlaneService.StartRun", Outcome: pb.AuditOutcome_AUDIT_OUTCOME_SUCCEEDED, WireProtocol: pb.WireProtocol_WIRE_PROTOCOL_GRPC_PROTOBUF, Reason: "Keep CASE"}}}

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
			exerciseAdmin(t, c)
			exerciseWatch(t, c)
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

type watchStream struct {
	grpc.ClientStream

	ctx    context.Context
	header func(context.Context) error
}

func (*watchStream) SendMsg(any) error              { return nil }
func (*watchStream) CloseSend() error               { return nil }
func (s *watchStream) Header() (metadata.MD, error) { return nil, s.header(s.ctx) }

func (s *watchStream) RecvMsg(any) error {
	select {
	case <-s.ctx.Done():
		return s.ctx.Err()
	case <-time.After(2 * time.Second):
		return io.EOF
	}
}

func watchClient(t *testing.T, header func(context.Context) error) *Client {
	t.Helper()
	conn, err := grpc.NewClient("passthrough:///watch", grpc.WithTransportCredentials(credentials.NewTLS(nil)),
		grpc.WithStreamInterceptor(func(ctx context.Context, _ *grpc.StreamDesc, _ *grpc.ClientConn,
			_ string, _ grpc.Streamer, _ ...grpc.CallOption,
		) (grpc.ClientStream, error) {
			return &watchStream{ctx: ctx, header: header}, nil
		}))
	check(t, err)
	c := &Client{conn: conn, id: signer{Identity: identity()}}
	t.Cleanup(func() { check(t, c.Close()) })
	return c
}

func TestWatchFirstCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c := watchClient(t, func(stream context.Context) error {
			<-stream.Done()
			cancel()
			return stream.Err()
		})
		err := c.Watch(ctx, time.Second, WatchQuery{}, func(Result) error { return nil })
		if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
}

func TestWatchSharedBudget(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	public, err := ssh.NewPublicKey(pub)
	check(t, err)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(key, "", []byte("test"))
	check(t, err)
	synctest.Test(t, func(t *testing.T) {
		c := watchClient(t, func(context.Context) error {
			time.Sleep(600 * time.Millisecond)
			return nil
		})
		c.id.Identity = Identity{
			Fingerprint:  ssh.FingerprintSHA256(public),
			ReadIdentity: func() ([]byte, error) { return pem.EncodeToMemory(block), nil },
			Prompt: func(context.Context) ([]byte, error) {
				time.Sleep(600 * time.Millisecond)
				return []byte("test"), nil
			},
		}
		err := c.Watch(t.Context(), time.Second, WatchQuery{}, func(Result) error { return nil })
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	})
}

func TestWatchAfterHeader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := watchClient(t, func(context.Context) error { return nil })
		check(t, c.Watch(t.Context(), time.Second, WatchQuery{}, func(Result) error { return nil }))
	})
}

func TestWatchSignerDeadline(t *testing.T) {
	defer goleak.VerifyNone(t)
	path := filepath.Join(t.TempDir(), "agent")
	t.Setenv("SSH_AUTH_SOCK", path)
	l, err := new(net.ListenConfig).Listen(t.Context(), "unix", path)
	check(t, err)
	defer l.Close()
	// Leave the agent connection queued so the signer waits for a reply.
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	err = new(Client).Watch(ctx, 50*time.Millisecond, WatchQuery{}, func(Result) error { return nil })
	if !errors.Is(err, context.DeadlineExceeded) || Classify(err).Code != Interrupted || ctx.Err() != nil {
		t.Fatal(err, ctx.Err())
	}
}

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
	for _, bad := range []string{
		strings.Replace(page, "cold_start", "unknown", 1),
		strings.Replace(page, "1/2", "1/0", 1),
		strings.Replace(page, "false", "null", 1),
		strings.Replace(page, `"allowed":`, `"drop_ratio":null,"allowed":`, 1),
		strings.Replace(page, `"allowed":`, `"churn_ratio":null,"allowed":`, 1),
		strings.Replace(page, `"key":`, `"addr_count":null,"key":`, 1),
		strings.Replace(page, `"key":`, `"cover_sha256":null,"key":`, 1),
		strings.Replace(page, `"max_drop_ratio":`, `"max_churn_ratio":null,"max_drop_ratio":`, 1),
	} {
		if _, err := decodeHTTP(200, []byte(bad), out); !errors.Is(err, ErrResponse) {
			t.Fatal(bad, err)
		}
	}
}

func exerciseAdmin(t *testing.T, c *Client) {
	t.Helper()
	ctx := t.Context()
	r, err := c.Audit(ctx, AuditQuery{Since: "2026-01-01T00:00:00Z", Until: "2026-12-28T00:00:00Z", Actor: "alice", Action: "run", Cursor: "page"})
	check(t, err)
	if r["next_cursor"] != "next" || !strings.Contains(fmt.Sprint(r), "Keep CASE") {
		t.Fatal(r)
	}
	_, err = c.KeysList(ctx, KeysQuery{})
	check(t, err)
	exerciseMutations(t, c)
}

func exerciseMutations(t *testing.T, c *Client) {
	t.Helper()
	ctx := t.Context()
	_, err := c.KeysRequestAdd(ctx, KeyRequest{Subject: "alice", Role: "viewer", AuthScheme: macScheme, Reason: "test"}, idemID)
	check(t, err)
	_, err = c.KeysApproveAdd(ctx, idemID, "test", idemID)
	check(t, err)
	_, err = c.KeysRevoke(ctx, "key", "test", idemID)
	check(t, err)
	_, err = c.BreakerRequestOverride(ctx, "NO/file/default/ipv4/aggregate", strings.Repeat("a", 64), "test", idemID)
	check(t, err)
	_, err = c.BreakerApproveOverride(ctx, idemID, "test", idemID)
	check(t, err)
}

func serveWatch(stream grpc.ServerStream, body []byte) error {
	q := &pb.WatchEventsRequest{}
	if err := proto.Unmarshal(body, q); err != nil {
		return err
	}
	if q.GetCountry() == "DE" {
		<-stream.Context().Done()
		return status.Error(codes.Canceled, "closed")
	}
	if err := stream.SendHeader(metadata.Pairs("ready", "true")); err != nil {
		return err
	}
	event := &pb.Event{EventId: idemID, Country: q.GetCountry(), Type: pb.EventType_EVENT_TYPE_CYCLE, OccurredAt: timestamppb.Now()}
	event.Payload = &pb.Event_Run{Run: &pb.Run{RunId: idemID, Country: "NO", Target: pb.TargetKind_TARGET_KIND_FILE, State: pb.RunState_RUN_STATE_SUCCEEDED, AcceptedAt: timestamppb.Now()}}
	switch q.GetCountry() {
	case "FR":
		event.EventId = "bad"
	case "IT":
		event.Payload = nil
	case "ES":
		event.Type = pb.EventType_EVENT_TYPE_KEY
	case "PL":
		event.GetRun().RunId = "bad"
	}
	b, err := proto.Marshal(&pb.WatchEventsResponse{Event: event})
	if err != nil {
		return err
	}
	return stream.SendMsg(b)
}

func exerciseWatch(t *testing.T, c *Client) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	calls := 0
	emit := func(r Result) error {
		calls++
		if r["type"] != "cycle" || r["country"] != "NO" {
			t.Error(r)
		}
		return nil
	}
	check(t, c.Watch(ctx, time.Second, WatchQuery{Country: "NO", Types: []string{"cycle", "key"}}, emit))
	if calls != 1 {
		t.Fatal(calls)
	}
	if err := c.Watch(ctx, 50*time.Millisecond, WatchQuery{Country: "DE"}, emit); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	for _, cc := range []string{"FR", "IT", "ES", "PL"} {
		if err := c.Watch(ctx, 0, WatchQuery{Country: cc}, emit); !errors.Is(err, ErrResponse) {
			t.Fatal(cc, err)
		}
	}
	if err := c.Watch(ctx, 0, WatchQuery{}, func(Result) error { return io.ErrClosedPipe }); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	child, stop := context.WithCancel(ctx)
	defer stop()
	timer := time.AfterFunc(50*time.Millisecond, stop)
	defer timer.Stop()
	if err := c.Watch(child, time.Second, WatchQuery{Country: "DE"}, emit); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, types := range [][]string{{""}, {"bad"}, {"cycle,breaker"}, {"key", "key"}} {
		if err := c.Watch(ctx, 0, WatchQuery{Types: types}, emit); !errors.Is(err, ErrInput) {
			t.Fatal(types, err)
		}
	}
}

func TestAdministrativeValidation(t *testing.T) {
	ctx := t.Context()
	c := &Client{}
	for _, q := range []AuditQuery{{Since: "bad"}, {Until: "2026-12-01T00:00:00+24:00"}, {Since: "2026-12-01T00:00:00Z", Until: "2026-11-01T00:00:00Z"}, {Actor: "BAD"}, {Action: "invalid"}, {Limit: 1001}, {Cursor: "!"}} {
		if _, err := c.Audit(ctx, q); !errors.Is(err, ErrInput) {
			t.Fatal(q, err)
		}
	}
	if _, err := c.KeysList(ctx, KeysQuery{Limit: 501}); !errors.Is(err, ErrInput) {
		t.Fatal(err)
	}
	for _, req := range []KeyRequest{
		{Subject: localAdmin, Role: "viewer"},
		{Subject: "alice", Role: "viewer", PublicKey: "ssh-ed25519 invalid"},
		{Subject: "alice", Role: "viewer", AuthScheme: "other"},
		{Subject: "alice", Role: "approver", AuthScheme: macScheme},
		{Subject: "alice", Role: "viewer", AuthScheme: macScheme, PublicKey: "bad"},
	} {
		if _, err := c.KeysRequestAdd(ctx, req, idemID); !errors.Is(err, ErrInput) {
			t.Fatal(req, err)
		}
	}
	for _, reason := range []string{"", "bad\n", strings.Repeat("x", 257)} {
		if _, err := c.KeysRevoke(ctx, "key", reason, idemID); !errors.Is(err, ErrInput) {
			t.Fatal(err)
		}
	}
	if _, err := c.BreakerRequestOverride(ctx, "bad", "bad", "test", idemID); !errors.Is(err, ErrInput) {
		t.Fatal(err)
	}
	if _, err := c.BreakerApproveOverride(ctx, "bad", "test", idemID); !errors.Is(err, ErrInput) {
		t.Fatal(err)
	}
	if _, err := c.KeysApproveAdd(ctx, "bad", "test", idemID); !errors.Is(err, ErrInput) {
		t.Fatal(err)
	}
	if _, err := c.KeysRevoke(ctx, "bad/id", "test", idemID); !errors.Is(err, ErrInput) {
		t.Fatal(err)
	}
	for _, msg := range []proto.Message{&pb.ListAuditRecordsResponse{Items: []*pb.AuditRecord{{}}}, &pb.RequestKeyResponse{}, &pb.ApproveBreakerOverrideResponse{}, &pb.ListKeysResponse{Items: []*pb.Key{{}}}} {
		if _, err := rpcResult(msg); !errors.Is(err, ErrResponse) {
			t.Fatal(msg, err)
		}
	}
	audit := `{"items":[{"record_id":"` + idemID + `","recorded_at":"2026-12-28T00:00:00Z","actor":"local-host-admin","key_id":"","action":"bootstrap.import_keys","operation":"bootstrap.import_keys","outcome":"denied","request_id":"` + idemID + `","wire_protocol":"local","error_reason":"SOD_SAME_PRINCIPAL"}],"next_cursor":""}`
	if !validResponse(&pb.ListAuditRecordsResponse{}, []byte(audit)) {
		t.Fatal(audit)
	}
	for _, field := range []string{idemID, "2026-12-28T00:00:00Z", "local-host-admin", "denied", "SOD_SAME_PRINCIPAL", "bootstrap.import_keys", `"local"`} {
		if validResponse(&pb.ListAuditRecordsResponse{}, []byte(strings.Replace(audit, field, "bad", 1))) {
			t.Fatal(field)
		}
	}
}

const (
	keyJSON      = `{"key_id":"key","principal":"alice","role":"viewer","auth_scheme":"ed25519","state":"active","created_at":"2026-12-28T00:00:00Z"}`
	overrideJSON = `{"request_id":"` + idemID + `","key":{"country":"NO","target":"file","instance":"default","family":"ipv4","policy":"aggregate"},"state":"pending","candidate_sha256":"` + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `","requested_by":"alice","request_reason":"test","requested_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:15:00Z"}`
)

func TestMutationBodies(t *testing.T) {
	cfg, cert, key := certificates(t)
	bodies := map[string]string{}
	var mu sync.Mutex
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		verifyHeaders(t, r.Method+" "+r.RequestURI, body, r.Header.Get)
		mu.Lock()
		defer mu.Unlock()
		if first, ok := bodies[r.URL.Path]; ok && first != string(body) {
			t.Error("body changed", r.URL.Path)
		}
		bodies[r.URL.Path] = string(body)
		reply := keyJSON
		if strings.HasPrefix(r.URL.Path, "/v1/breaker/") {
			reply = overrideJSON
		}
		if _, err = io.WriteString(w, reply); err != nil {
			t.Error(err)
		}
	}))
	srv.TLS = cfg
	srv.StartTLS()
	defer srv.Close()
	c, err := New(t.Context(), srv.URL, trace, identity(), cert, cert, key)
	check(t, err)
	defer func() { check(t, c.Close()) }()
	for range 20 {
		exerciseMutations(t, c)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 5 {
		t.Fatal(len(bodies))
	}
}

func TestAdminNullFields(t *testing.T) {
	audit := `{"record_id":"` + idemID + `","recorded_at":"2026-12-28T00:00:00Z","actor":"alice","key_id":"key","operation":"georoute.v1.ControlPlaneService.GetStatus","outcome":"failed","request_id":"` + idemID + `","wire_protocol":"http-json"}`
	for _, tc := range []struct {
		out          proto.Message
		item, fields string
		page         bool
	}{
		{&pb.ListAuditRecordsResponse{}, audit, "action reason resource error_reason", true},
		{&pb.RequestBreakerOverrideResponse{}, overrideJSON, "decided_by decision_reason", false},
		{&pb.ListKeysResponse{}, keyJSON, "public_key requested_by approved_by request_id", true},
		{&pb.ApproveKeyResponse{}, keyJSON, "public_key requested_by approved_by request_id", false},
	} {
		decode := func(item string) error {
			if tc.page {
				item = `{"items":[` + item + `],"next_cursor":""}`
			}
			_, err := decodeHTTP(http.StatusOK, []byte(item), tc.out)
			return err
		}
		check(t, decode(tc.item))
		for field := range strings.FieldsSeq(tc.fields) {
			if err := decode(`{"` + field + `":null,` + tc.item[1:]); !errors.Is(err, ErrResponse) {
				t.Fatal(field, err)
			}
		}
	}
}

package controlplane

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/ioplane/georoute/api/gen/georoute/v1"
	"github.com/ioplane/georoute/internal/controlplane/auth"
)

func (o *testOps) Watch(ctx context.Context, _ EventFilter, _ func(Event) error) error {
	<-ctx.Done()
	return ctx.Err()
}

type endpoint struct {
	conn   *grpc.ClientConn
	client pb.ControlPlaneServiceClient
}

func (f *fixture) rpc(t *testing.T, unix, mutual bool) endpoint {
	t.Helper()
	var server *GRPCServer
	var err error
	var creds credentials.TransportCredentials
	if unix {
		server, err = NewUDSGRPCServer(filepath.Join(t.TempDir(), "api.sock"), 0, f.svc)
		creds = insecure.NewCredentials()
	} else {
		cert := testCertificate(t)
		pool := x509.NewCertPool()
		pool.AddCert(cert.Leaf)
		cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
		var ca []byte
		if mutual {
			ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
			cfg.Certificates = []tls.Certificate{cert}
		}
		server, err = NewGRPCServer("127.0.0.1:0", f.svc, cert, ca)
		creds = credentials.NewTLS(cfg)
	}
	check(t, err)
	check(t, server.PreBind(t.Context()))
	addr := "passthrough:///" + server.Addr()
	if unix {
		addr = "unix://" + server.Addr()
	}
	done := make(chan error, 1)
	go func() { done <- server.Start() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		check(t, server.Shutdown(ctx))
		check(t, <-done)
	})
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
	check(t, err)
	t.Cleanup(func() { check(t, conn.Close()) })
	return endpoint{conn, pb.NewControlPlaneServiceClient(conn)}
}

func signed(t *testing.T, a signer, method string, b []byte, id string) context.Context {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, rpcPrefix+method, nil)
	check(t, err)
	a.sign(t, r, string(b), id)
	md := metadata.Pairs("traceparent", traceHeader)
	for k, v := range r.Header {
		md.Set(k, v...)
	}
	return metadata.NewOutgoingContext(t.Context(), md)
}

func wire(t *testing.T, m proto.Message) []byte {
	t.Helper()
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	check(t, err)
	return b
}

func invoke(t *testing.T, c endpoint, a signer, m proto.Message, id string) (proto.Message, error) {
	t.Helper()
	name := strings.TrimSuffix(string(m.ProtoReflect().Descriptor().Name()), "Request")
	ctx := signed(t, a, name, wire(t, m), id)
	method := reflect.ValueOf(c.client).MethodByName(name)
	values := method.Call([]reflect.Value{reflect.ValueOf(ctx), reflect.ValueOf(m)})
	if err, ok := reflect.TypeAssert[error](values[1]); ok {
		return nil, err
	}
	return values[0].Interface().(proto.Message), nil
}

func detail(t *testing.T, err error, code codes.Code) *pb.ErrorDetail {
	t.Helper()
	st := status.Convert(err)
	if st.Code() != code || len(st.Details()) != 1 {
		t.Fatalf("expected %v with detail, got %v", code, err)
	}
	d := st.Details()[0].(*pb.ErrorDetail)
	if !uuidPattern.MatchString(d.GetRequestId()) || (len(d.GetErrors()) > 0) != (code == codes.InvalidArgument) {
		t.Fatal(d)
	}
	return d
}

func TestRawGRPC(t *testing.T) {
	f := setup(t, false)
	c := f.rpc(t, false, true)
	a := f.admins[0]
	bad := []byte{0xff}
	call := func(ctx context.Context, b []byte) error {
		var out []byte
		return c.conn.Invoke(ctx, rpcPrefix+"GetStatus", b, &out, grpc.ForceCodecV2(rawCodec{}))
	}
	detail(t, call(signed(t, a, "GetStatus", nil, ""), bad), codes.Unauthenticated)
	detail(t, call(signed(t, a, "GetStatus", bad, ""), bad), codes.InvalidArgument)
	ctx := signed(t, a, "GetStatus", nil, "")
	detail(t, call(metadata.AppendToOutgoingContext(ctx, "x-georoute-key-id", "alice"), nil), codes.Unauthenticated)
	var hdr metadata.MD
	_, err := c.client.GetStatus(ctx, &pb.GetStatusRequest{}, grpc.Header(&hdr))
	check(t, err)
	if hdr.Get("traceparent")[0] != traceHeader || hdr.Get("x-request-id")[0] == "" || f.traces.Load() == 0 {
		t.Fatal(hdr)
	}
	err = c.conn.Invoke(ctx, rpcPrefix+"Missing", &pb.GetStatusRequest{}, &pb.GetStatusResponse{})
	if status.Code(err) != codes.Unimplemented {
		t.Fatal(err)
	}
	if err = call(ctx, make([]byte, auth.MaxBodyBytes+1)); status.Code(err) != codes.ResourceExhausted {
		t.Fatal(err)
	}
	if detail(t, err, codes.ResourceExhausted).GetReason() != wireReason(auth.ReasonPayloadTooLarge) {
		t.Fatal(err)
	}
	for _, size := range []int{auth.MaxBodyBytes - 4, auth.MaxBodyBytes - 3} {
		msg := &pb.GetStatusRequest{Country: strings.Repeat("a", size)}
		compressed := signed(t, a, "GetStatus", wire(t, msg), "")
		_, err = c.client.GetStatus(compressed, msg, grpc.UseCompressor("gzip"))
		if len(wire(t, msg)) > auth.MaxBodyBytes {
			if detail(t, err, codes.ResourceExhausted).GetReason() != wireReason(auth.ReasonPayloadTooLarge) {
				t.Fatal(err)
			}
		} else {
			detail(t, err, codes.InvalidArgument)
		}
	}
	noncanonical := []byte{10, 2, 'U', 'Z', 10, 2, 'U', 'S'}
	check(t, call(signed(t, a, "GetStatus", noncanonical, ""), noncanonical))
}

func TestUnixSocket(t *testing.T) {
	f := setup(t, false)
	dir := t.TempDir()
	path := filepath.Join(dir, "api.sock")
	for _, mode := range []os.FileMode{0o666, 0o777} {
		if _, err := NewUDSGRPCServer(path, mode, f.svc); err == nil {
			t.Fatal(mode)
		}
	}
	for _, mode := range []os.FileMode{0o600, 0o660} {
		srv, err := NewUDSGRPCServer(path, mode, f.svc)
		check(t, err)
		stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		check(t, err)
		stale.SetUnlinkOnClose(false)
		check(t, stale.Close())
		check(t, srv.PreBind(t.Context()))
		info, err := os.Lstat(path)
		check(t, err)
		if info.Mode().Perm() != mode {
			t.Fatal(info.Mode())
		}
		if prepareSocket(t.Context(), path) == nil {
			t.Fatal("replaced active listener")
		}
		check(t, srv.Shutdown(t.Context()))
		if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	if _, err := NewUDSGRPCServer(dir+"/../api.sock", 0, f.svc); err == nil {
		t.Fatal("parent traversal")
	}
	check(t, os.Symlink(dir, path))
	if prepareSocket(t.Context(), path) == nil || prepareSocket(t.Context(), filepath.Join(path, "api")) == nil {
		t.Fatal("symlink accepted")
	}
}

func FuzzGRPCMetadataAndRawMessage(f *testing.F) {
	f.Add("x-georoute-key-id", "name", []byte{0xff})
	f.Add("idempotency-key", "", []byte{})
	f.Fuzz(func(t *testing.T, k, v string, b []byte) {
		if len(b) > auth.MaxBodyBytes || len(k)+len(v) > auth.MaxHeaderBlockBytes {
			t.Skip()
		}
		if _, err := auth.ParseHeaders(metadata.Pairs(k, v, k, v), false); err == nil {
			t.Fatal("duplicate accepted")
		}
		for op := range rpcRequests() {
			if _, err := decodeRPC(op, b); err != nil && failure(err).Reason == auth.ReasonInternal {
				t.Fatal(op, err)
			}
		}
	})
}

func mustCall(t *testing.T, c endpoint, a signer, m proto.Message) proto.Message {
	t.Helper()
	name := strings.TrimSuffix(string(m.ProtoReflect().Descriptor().Name()), "Request")
	policy, ok := auth.PolicyFor(auth.Operation("georoute.v1.ControlPlaneService." + name))
	if !ok {
		t.Fatal(name)
	}
	id := ""
	if policy.Mutation() {
		id = uuid.NewString()
	}
	v, err := invoke(t, c, a, m, id)
	check(t, err)
	return v
}

func TestRPCRegistry(t *testing.T) {
	f := setup(t, false)
	viewer := f.enroll(t, "observer", auth.RoleViewer, false)
	operator := f.enroll(t, "operator", auth.RoleOperator, true)
	approver := f.enroll(t, "approver", auth.RoleApprover, false)
	for _, c := range []endpoint{f.rpc(t, false, false), f.rpc(t, true, false)} {
		stream := watchRPC(t, c, viewer, &pb.WatchEventsRequest{})
		req := &pb.RequestKeyRequest{
			Subject: "guest", Role: wireRole(auth.RoleViewer), Reason: "grant",
			PublicKey: identity(t, "guest", auth.RoleViewer).key.PublicKey,
		}
		k := mustCall(t, c, f.admins[0], req).(*pb.RequestKeyResponse).GetKey()
		if k.GetAuthScheme() != wireScheme(auth.AuthSchemeEd25519) {
			t.Fatal(k)
		}
		mustCall(t, c, f.admins[0], &pb.GetKeyRequestRequest{RequestId: k.GetRequestId()})
		approve := &pb.ApproveKeyRequest{RequestId: k.GetRequestId(), Reason: "approve"}
		key := mustCall(t, c, f.admins[1], approve).(*pb.ApproveKeyResponse).GetKey()
		mustCall(t, c, f.admins[0], &pb.RevokeKeyRequest{KeyId: key.GetKeyId(), Reason: "remove"})
		for _, state := range []auth.KeyState{auth.KeyStateActive, auth.KeyStateRevoked} {
			v, err := stream.Recv()
			check(t, err)
			e := v.GetEvent().GetKey()
			if e.GetState() != wireState(state) || e.GetKeyId() != key.GetKeyId() {
				t.Fatal(e)
			}
		}
		for _, approvedRequest := range []bool{true, false} {
			request := &pb.RequestBreakerOverrideRequest{
				Reason: "review", CandidateSha256: strings.Repeat("a", 64),
				Key: wireBreaker(BreakerKey{"US", "file", "default", "ipv4", "aggregate"}),
			}
			o := mustCall(t, c, operator, request).(*pb.RequestBreakerOverrideResponse).GetOverride()
			id := o.GetRequestId()
			mustCall(t, c, operator, &pb.GetBreakerOverrideRequest{RequestId: id})
			if approvedRequest {
				mustCall(t, c, approver, &pb.ApproveBreakerOverrideRequest{RequestId: id, Reason: "allow"})
			} else {
				mustCall(t, c, approver, &pb.RejectBreakerOverrideRequest{RequestId: id, Reason: "deny"})
			}
			for range 2 {
				msg, err := stream.Recv()
				check(t, err)
				if msg.GetEvent().GetBreaker().GetOverrideRequestId() != id {
					t.Fatal(msg)
				}
			}
		}
	}
}

func TestRPCValidation(t *testing.T) {
	for _, tc := range []struct {
		msg   proto.Message
		field string
	}{
		{&pb.GetStatusRequest{Country: "AA"}, "country"},
		{&pb.GetTargetRequest{}, "target"},
		{&pb.GetRunRequest{}, "run_id"},
		{&pb.GetBreakerBaselineRequest{}, "key"},
		{&pb.RequestBreakerOverrideRequest{}, "key"},
		{
			&pb.RequestBreakerOverrideRequest{Key: wireBreaker(BreakerKey{"US", "file", "default", "ipv4", "aggregate"})},
			"candidate_sha256",
		},
		{&pb.StartRunRequest{}, "country"},
		{&pb.StartRunRequest{Country: "US"}, "target"},
		{&pb.ApproveKeyRequest{}, "request_id"},
		{&pb.RevokeKeyRequest{}, "key_id"},
		{&pb.RequestKeyRequest{Subject: "guest"}, "role"},
		{&pb.ListKeysRequest{Limit: 501}, "limit"},
		{&pb.ListPrefixesRequest{Country: "US", Policy: 201}, "policy"},
		{&pb.ListAuditRecordsRequest{Since: &timestamppb.Timestamp{Nanos: 1}}, "since"},
		{&pb.ListAuditRecordsRequest{Since: timestamppb.New(time.Unix(1, 0)), Action: "bad"}, "action"},
	} {
		name := strings.TrimSuffix(string(tc.msg.ProtoReflect().Descriptor().Name()), "Request")
		_, err := decodeRPC(auth.Operation("georoute.v1.ControlPlaneService."+name), wire(t, tc.msg))
		if err == nil {
			t.Fatal(name)
		}
		d := detail(t, rpcError(uuid.NewString(), err).Err(), codes.InvalidArgument)
		if d.GetErrors()[0].GetField() != tc.field {
			t.Fatal(name, d)
		}
	}
}

func TestRPCNumbersAndDetails(t *testing.T) {
	id := uuid.NewString()
	if _, err := rpcResponse(auth.OpGetRun, Run{IPv4Prefixes: new(-1)}); err == nil {
		t.Fatal("negative count")
	}
	v, err := rpcResponse(auth.OpGetStatus, entries[CountryStatus]{[]CountryStatus{{IPv4Prefixes: 7, IPv6Prefixes: 2}}})
	check(t, err)
	if v.(*pb.GetStatusResponse).GetItems()[0].GetIpv4Prefixes() != 7 {
		t.Fatal(v)
	}
	v, err = rpcResponse(auth.OpListPrefixes, PrefixPage{Items: []Prefix{{"192.0.2.0/24", "ipv4", "201"}}})
	check(t, err)
	if v.(*pb.ListPrefixesResponse).GetItems()[0].GetPolicy() != pb.PolicyGroup_POLICY_GROUP_201 {
		t.Fatal(v)
	}
	e := problem(auth.ReasonInvalidArgument)
	e.Violations = make([]auth.FieldViolation, auth.MaxFieldViolations+1)
	if len(detail(t, rpcError(id, e).Err(), codes.InvalidArgument).GetErrors()) != auth.MaxFieldViolations {
		t.Fatal("violations")
	}
	detail(t, rpcError(id, context.DeadlineExceeded).Err(), codes.DeadlineExceeded)
}

func TestSocketReplacement(t *testing.T) {
	f := setup(t, false)
	path := filepath.Join(t.TempDir(), "socket")
	srv, err := NewUDSGRPCServer(path, 0, f.svc)
	check(t, err)
	if srv.Start() == nil {
		t.Fatal("missing prebind")
	}
	check(t, srv.PreBind(t.Context()))
	if srv.PreBind(t.Context()) == nil {
		t.Fatal("double prebind")
	}
	var dialer net.Dialer
	c, err := dialer.DialContext(t.Context(), "unix", path)
	check(t, err)
	if !localPeer(c) {
		t.Fatal("same UID rejected")
	}
	raw, err := c.(*net.UnixConn).SyscallConn()
	check(t, err)
	var accepted bool
	check(t, raw.Control(func(fd uintptr) { accepted = peerMatches(int(fd), os.Geteuid()+1) }))
	check(t, c.Close())
	if accepted {
		t.Fatal("different UID accepted")
	}
	check(t, os.Rename(path, path+".old"))
	check(t, os.WriteFile(path, []byte("keep"), 0o600))
	check(t, srv.Shutdown(t.Context()))
	rawFile, err := os.ReadFile(path)
	check(t, err)
	if string(rawFile) != "keep" || prepareSocket(t.Context(), path) == nil {
		t.Fatal("replaced unrelated file")
	}
}

//go:build !windows

package grctl

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

const requestUUID = "0b0f1c52-6a53-4f3f-8f0e-2d1c3b4a5968"

// Use the client's registered descriptors so CLI tests need no generated API imports.
func serveCommand(_ any, stream grpc.ServerStream) error {
	method, ok := grpc.MethodFromServerStream(stream)
	if !ok {
		return io.ErrUnexpectedEOF
	}
	name := strings.TrimPrefix(method, "/georoute.v1.ControlPlaneService/")
	typ, err := protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName("georoute.v1." + name + "Request"))
	if err != nil {
		return err
	}
	req := typ.New()
	if err = stream.RecvMsg(req.Interface()); err != nil {
		return err
	}
	typ, err = protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName("georoute.v1." + name + "Response"))
	if err != nil {
		return err
	}
	reply := typ.New().Interface()
	data := "{}"
	switch name {
	case "WatchEvents":
		cc := req.Get(req.Descriptor().Fields().ByName("country")).String()
		if cc == "DE" {
			<-stream.Context().Done()
			return stream.Context().Err()
		}
		if err = stream.SendHeader(metadata.Pairs("ready", "true")); err != nil {
			return err
		}
		if cc == "FR" {
			time.Sleep(1100 * time.Millisecond)
		}
		data = `{"event":{"event_id":"` + requestUUID + `","country":"NO","occurred_at":"2026-12-28T00:00:00Z","type":"EVENT_TYPE_TARGET","target":{"instance":"x\u001b\u202e"}}}`
	case "ListKeys", "ListAuditRecords":
		data = `{"next_cursor":"next"}`
	case "RequestKey", "ApproveKey", "RevokeKey":
		data = `{"key":{"principal":"alice","key_id":"key","role":"ROLE_VIEWER","state":"KEY_STATE_ACTIVE","auth_scheme":"AUTH_SCHEME_ED25519","created_at":"2026-12-28T00:00:00Z"}}`
	case "RequestBreakerOverride", "ApproveBreakerOverride":
		data = `{"override":{"request_id":"` + requestUUID + `","key":{"country":"NO","target":"TARGET_KIND_FILE","instance":"default","family":"ADDRESS_FAMILY_IPV4","policy":"POLICY_GROUP_AGGREGATE"},"state":"OVERRIDE_STATE_PENDING","candidate_sha256":"` + strings.Repeat("a", 64) + `","requested_by":"alice","request_reason":"test","requested_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:15:00Z"}}`
	}
	if err = protojson.Unmarshal([]byte(data), reply); err != nil {
		return err
	}
	if name == "WatchEvents" {
		if err = stream.SendMsg(reply); err != nil {
			return err
		}
	}
	return stream.SendMsg(reply)
}

func TestStreamingCLI(t *testing.T) {
	defer goleak.VerifyNone(t)
	for _, network := range []string{"tcp", "unix"} {
		t.Run(network, func(t *testing.T) {
			dir := setup(t)
			ca := remoteServer(t, dir, nil)
			defer ca.Close()
			t.Setenv("GRCTL_AUTH", "automation")
			t.Setenv("GRCTL_HMAC_KEY_FILE", file(t, dir, "master", strings.Repeat("01", 32)))
			opts := []grpc.ServerOption{grpc.UnknownServiceHandler(serveCommand)}
			addr := "localhost:0"
			if network == "unix" {
				addr = filepath.Join(dir, "socket")
				t.Setenv("GRCTL_CA_FILE", "")
			} else {
				cert := ca.TLS.Certificates[0]
				tmpl := *ca.Certificate()
				tmpl.DNSNames = []string{"localhost"}
				tmpl.IPAddresses = nil
				der, e := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, tmpl.PublicKey, cert.PrivateKey)
				check(t, e)
				cert.Certificate = [][]byte{der}
				cert.Leaf = nil
				t.Setenv("GRCTL_CA_FILE", file(t, dir, "localhost.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))))
				opts = append(opts, grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})))
			}
			l, err := new(net.ListenConfig).Listen(t.Context(), network, addr)
			check(t, err)
			if network == "unix" {
				check(t, os.Chmod(addr, 0o600))
				t.Setenv("GRCTL_ENDPOINT", "unix://"+addr)
			} else {
				_, port, e := net.SplitHostPort(l.Addr().String())
				check(t, e)
				t.Setenv("GRCTL_ENDPOINT", "grpcs://localhost:"+port)
			}
			srv := grpc.NewServer(opts...)
			defer srv.Stop()
			go func() {
				if e := srv.Serve(l); e != nil && !errors.Is(e, grpc.ErrServerStopped) {
					t.Error(e)
				}
			}()
			for _, cmd := range []string{
				"audit",
				"keys list",
				"keys revoke key --reason=test",
				"keys approve-add " + requestUUID + " --reason=test",
				"keys request-add --subject=alice --role=viewer --auth-scheme=hkdf-hmac-sha256 --reason=test",
				"breaker approve-override " + requestUUID + " --reason=test",
				"breaker request-override NO/file/default/ipv4/aggregate --reason=test --candidate-sha256=" + strings.Repeat("a", 64),
			} {
				invoke(t, 0, strings.Fields(cmd)...)
			}
			for _, mode := range []string{"json", "yaml", "table"} {
				out, stderr := invoke(t, 0, "watch", "--type=target", "--type=cycle", "-o", mode)
				if stderr != "" || strings.ContainsAny(out, "\x1b\u202e") || strings.Count(out, requestUUID) != 2 {
					t.Fatal(mode, out, stderr)
				}
				if mode == "json" && strings.Count(out, "\n") != 2 ||
					mode == "yaml" && (strings.Count(out, "---\n") != 2 || strings.Count(out, `country: "NO"`) != 2) {
					t.Fatal(out)
				}
			}
			invoke(t, 2, "watch", "--type=key", "--type=key")
			invoke(t, 2, "watch", "--type=key,cycle")
			invoke(t, 2, "watch", "--type=bad")
			invoke(t, 2, "watch", "--type=")
			invoke(t, 5, "watch", "--country=DE", "--timeout=1s")
			invoke(t, 0, "watch", "--country=FR", "--timeout=1s")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			timer := time.AfterFunc(100*time.Millisecond, cancel)
			defer timer.Stop()
			if Run(ctx, []string{"watch", "--country=DE"}, "", "", nil, io.Discard, io.Discard) != 5 {
				t.Fatal("cancel")
			}
		})
	}
}

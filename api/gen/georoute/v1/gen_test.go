package georoutev1

import (
	"testing"

	"go.uber.org/goleak"
	"google.golang.org/protobuf/proto"
)

func TestControlPlaneBindings(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, msg := range []proto.Message{
		&ErrorDetail{Reason: ErrorReason_ERROR_REASON_NONCE_REUSED},
		&Key{KeyId: "op-alice", Principal: "alice", Role: Role_ROLE_OPERATOR},
		&AuditRecord{Actor: "alice", Outcome: AuditOutcome_AUDIT_OUTCOME_DENIED},
		&BreakerKey{Country: "UZ", Family: AddressFamily_ADDRESS_FAMILY_IPV4},
		&RequestKeyRequest{Subject: "alice", AuthScheme: AuthScheme_AUTH_SCHEME_ED25519},
	} {
		data, err := proto.Marshal(msg)
		if err != nil {
			t.Fatal(err)
		}
		got := msg.ProtoReflect().New().Interface()
		if err = proto.Unmarshal(data, got); err != nil || !proto.Equal(msg, got) {
			t.Fatalf("%T round trip: %v, %v", msg, got, err)
		}
	}

	desc := &ControlPlaneService_ServiceDesc
	if desc.ServiceName != "georoute.v1.ControlPlaneService" || len(desc.Methods) != 21 ||
		len(desc.Streams) != 1 || desc.Streams[0].StreamName != "WatchEvents" ||
		!desc.Streams[0].ServerStreams || desc.Streams[0].ClientStreams {
		t.Fatalf("unexpected descriptor: %+v", desc)
	}
}

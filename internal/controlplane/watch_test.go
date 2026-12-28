package controlplane

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"

	pb "github.com/ioplane/georoute/api/gen/georoute/v1"
	"github.com/ioplane/georoute/internal/controlplane/auth"
)

func watchRPC(t *testing.T, c endpoint, a signer, m *pb.WatchEventsRequest,
) grpc.ServerStreamingClient[pb.WatchEventsResponse] {
	t.Helper()
	ctx, cancel := context.WithTimeout(signed(t, a, "WatchEvents", wire(t, m), ""), 5*time.Second)
	t.Cleanup(cancel)
	stream, err := c.client.WatchEvents(ctx, m)
	check(t, err)
	_, err = stream.Header()
	check(t, err)
	return stream
}

func TestWatchEvents(t *testing.T) {
	f := setup(t, false)
	tls, uds := f.rpc(t, false, false), f.rpc(t, true, false)
	actor := f.enroll(t, "viewer", auth.RoleViewer, true)
	req := &pb.WatchEventsRequest{Country: "US"}
	streams := make([]grpc.ServerStreamingClient[pb.WatchEventsResponse], maxStreams)
	streams[0] = watchRPC(t, tls, actor, req)
	for i := 1; i < len(streams); i++ {
		streams[i] = watchRPC(t, uds, actor, req)
	}
	_, err := watchRPC(t, uds, actor, req).Recv()
	if detail(t, err, codes.ResourceExhausted).GetReason() != wireReason(auth.ReasonResourceExhausted) {
		t.Fatal(err)
	}
	b := f.svc.events
	b.Publish(Event{Type: EventTypeCycle, Country: "UZ", Run: &Run{}})
	b.Publish(Event{Type: EventTypeCycle, Country: "US", Run: &Run{RunID: f.ops.runID}})
	b.Publish(Event{
		Type: EventTypeBreaker, Country: "US",
		Breaker: &BreakerEvent{Decision: &BreakerDecision{Allowed: true}},
	})
	b.Publish(Event{Type: EventTypeTarget, Country: "US", Target: &Target{Target: "file"}})
	other := f.enroll(t, "other", auth.RoleViewer, false)
	check(t, f.store.RevokeKey(other.key.KeyID))
	for _, stream := range streams {
		for i := range 4 {
			msg, e := stream.Recv()
			check(t, e)
			v := msg.GetEvent()
			if int(v.GetType()) != i+1 || !uuidPattern.MatchString(v.GetEventId()) {
				t.Fatal(v)
			}
			if i == 3 && (v.GetKey().GetKeyId() != other.key.KeyID ||
				v.GetKey().ProtoReflect().Descriptor().Fields().Len() != 2) {
				t.Fatal(v)
			}
		}
	}

	start := time.Now()
	check(t, f.store.RevokeKey(actor.key.KeyID))
	for i, stream := range streams {
		_, err = stream.Recv()
		detail(t, err, codes.Unauthenticated)
		if time.Since(start) > time.Second {
			t.Fatalf("stream %d took over a second to close", i)
		}
	}
}

func TestWatchFilters(t *testing.T) {
	f := setup(t, false)
	c := f.rpc(t, true, false)
	for _, m := range []*pb.WatchEventsRequest{
		{Country: "OT"},
		{Country: "ZZ"},
		{Types: []pb.EventType{0}},
		{Types: []pb.EventType{1, 1}},
		{Types: []pb.EventType{99}},
	} {
		_, err := watchRPC(t, c, f.admins[0], m).Recv()
		d := detail(t, err, codes.InvalidArgument)
		if m.GetCountry() == "" && d.GetErrors()[0].GetField() != "types" {
			t.Fatal(d)
		}
	}
	b := f.svc.events
	sub, err := b.open(t.Context(), EventFilter{Types: []string{EventTypeKey}}, auth.Principal{}, nil)
	check(t, err)
	defer b.remove(sub)
	b.Publish(Event{Type: EventTypeCycle})
	for range eventBuffer {
		b.Publish(Event{Type: EventTypeKey})
	}
	if sub.cause() != nil {
		t.Fatal("early overflow")
	}
	b.Publish(Event{Type: EventTypeKey})
	if failure(sub.cause()).Reason != auth.ReasonResourceExhausted {
		t.Fatal(sub.cause())
	}
}

func TestWatchBackpressure(t *testing.T) {
	f := setup(t, false)
	c := f.rpc(t, true, false)
	stream := watchRPC(t, c, f.admins[0], &pb.WatchEventsRequest{})
	b := f.svc.events
	b.mu.Lock()
	var sub *subscription
	for sub = range b.streams {
		break
	}
	b.mu.Unlock()
	if sub == nil {
		t.Fatal("missing stream")
	}
	for range 10000 {
		b.Publish(Event{Type: EventTypeCycle, Country: "US", Run: &Run{RunID: f.ops.runID}})
		if sub.cause() != nil {
			break
		}
	}
	if sub.cause() == nil {
		t.Fatal("unbounded stream")
	}
	for {
		_, err := stream.Recv()
		if err == nil {
			continue
		}
		if detail(t, err, codes.ResourceExhausted).GetReason() != wireReason(auth.ReasonResourceExhausted) {
			t.Fatal(err)
		}
		break
	}
}

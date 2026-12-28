package controlplane

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	pb "github.com/ioplane/georoute/api/gen/georoute/v1"
	"github.com/ioplane/georoute/internal/controlplane/auth"
)

// Event types identify the public stream payload.
const (
	EventTypeCycle   = "cycle"
	EventTypeBreaker = "breaker"
	EventTypeTarget  = "target"
	EventTypeKey     = "key"
	maxStreams       = 4
	eventBuffer      = 32
)

// EventBroker multiplexes live notifications without retaining history.
type EventBroker struct {
	streams map[*subscription]struct{}
	mu      sync.Mutex
}

type subscription struct {
	done   <-chan struct{}
	cause  func() error
	cancel context.CancelCauseFunc
	queue  chan Event
	actor  auth.Principal
	filter EventFilter
}

func (b *EventBroker) open(ctx context.Context, f EventFilter, p auth.Principal,
	store *auth.Store,
) (*subscription, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if store != nil {
		k, err := store.KeyByID(p.KeyID)
		if err != nil {
			return nil, operationError(err)
		}
		if k.State != auth.KeyStateActive {
			return nil, problem(auth.ReasonAuthenticationFailed)
		}
		n := 0
		for sub := range b.streams {
			if sub.actor.ID == p.ID {
				n++
			}
		}
		if n >= maxStreams {
			return nil, problem(auth.ReasonResourceExhausted)
		}
	}
	if b.streams == nil {
		b.streams = make(map[*subscription]struct{})
	}
	child, cancel := context.WithCancelCause(ctx)
	sub := &subscription{
		done: child.Done(), cause: func() error { return context.Cause(child) }, actor: p,
		filter: f, queue: make(chan Event, eventBuffer), cancel: cancel,
	}
	b.streams[sub] = struct{}{}

	return sub, nil
}

func (b *EventBroker) remove(sub *subscription) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.streams, sub)
}

func (b *EventBroker) revoke(id string) {
	b.mu.Lock()
	for sub := range b.streams {
		if sub.actor.KeyID == id {
			sub.cancel(problem(auth.ReasonAuthenticationFailed))
		}
	}
	b.mu.Unlock()
	b.Publish(Event{Type: EventTypeKey, Key: &KeyEvent{id, auth.KeyStateRevoked}})
}

func (sub *subscription) offer(e Event) error {
	f := sub.filter
	if (f.Country != "" && e.Type != EventTypeKey && e.Country != f.Country) ||
		(len(f.Types) != 0 && !slices.Contains(f.Types, e.Type)) {
		return nil
	}
	select {
	case sub.queue <- e:
		return nil
	default:
		return problem(auth.ReasonResourceExhausted)
	}
}

// Publish queues one immutable event or terminates each lagging subscription.
func (b *EventBroker) Publish(e Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.streams) == 0 {
		return
	}
	e.EventID, e.OccurredAt = uuid.NewString(), time.Now().UTC()
	for sub := range b.streams {
		if err := sub.offer(e); err != nil {
			sub.cancel(err)
		}
	}
}

// Watch delivers matching events until cancellation or a delivery failure.
func (b *EventBroker) Watch(ctx context.Context, f EventFilter, emit func(Event) error) error {
	sub, err := b.open(ctx, f, auth.Principal{}, nil)
	if err != nil {
		return err
	}
	defer sub.cancel(nil)
	defer b.remove(sub)
	return sub.send(emit)
}

func (sub *subscription) send(emit func(Event) error) error {
	for {
		select {
		case <-sub.done:
			return operationError(sub.cause())
		case e := <-sub.queue:
			if err := sub.cause(); err != nil {
				return operationError(err)
			}
			if err := emit(e); err != nil {
				return operationError(err)
			}
		}
	}
}

func (s *GRPCServer) watch(ctx context.Context, stream grpc.ServerStream, req auth.AuthRequest, decode Decode) error {
	var sub *subscription
	_, err := s.svc.Execute(ctx, req, decode, func(v any, err error) (auth.StoredResponse, error) {
		if err != nil {
			return auth.StoredResponse{}, err
		}
		var ok bool
		sub, ok = v.(*subscription)
		if !ok {
			return auth.StoredResponse{}, problem(auth.ReasonInternal)
		}
		return auth.StoredResponse{}, nil
	})
	if err != nil {
		return transportError(rpcError(req.RequestID, err))
	}
	defer sub.cancel(nil)
	defer s.svc.events.remove(sub)
	if err = stream.SendHeader(nil); err != nil {
		return transportError(rpcError(req.RequestID, err))
	}
	if _, shared := s.svc.ops.(interface{ Broker() *EventBroker }); !shared {
		s.active.Go(func() { sub.cancel(s.svc.ops.Watch(ctx, sub.filter, sub.offer)) })
	}
	s.active.Go(func() {
		sub.cancel(sub.send(func(e Event) error {
			msg, err := wireEvent(e)
			if err != nil {
				return err
			}
			data, encodeErr := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
			if encodeErr != nil {
				return operationError(encodeErr)
			}
			return operationError(stream.SendMsg(data))
		}))
	})
	<-sub.done
	return transportError(rpcError(req.RequestID, sub.cause()))
}

func wireEvent(v Event) (*pb.WatchEventsResponse, error) {
	var w wireNumbers
	e := &pb.Event{
		EventId: v.EventID, Country: v.Country, OccurredAt: wireTime(v.OccurredAt),
		Type: pb.EventType(enumValue(pb.EventType_value, "EVENT_TYPE_", v.Type)),
	}
	switch {
	case v.Run != nil:
		e.Payload = &pb.Event_Run{Run: w.wireRun(v.Run)}
	case v.Target != nil:
		e.Payload = &pb.Event_Target{Target: w.wireDestination(*v.Target)}
	case v.Key != nil:
		e.Payload = &pb.Event_Key{Key: &pb.KeyEvent{KeyId: v.Key.KeyID, State: wireState(v.Key.State)}}
	case v.Breaker != nil:
		b := v.Breaker
		e.Payload = &pb.Event_Breaker{Breaker: &pb.BreakerEvent{
			Key: wireBreaker(b.Key), Decision: wireDecision(b.Decision),
			OverrideRequestId: b.OverrideRequestID, OverrideState: wireOverrideState(b.OverrideState),
		}}
	}
	if w.err != nil {
		return nil, w.err
	}
	return &pb.WatchEventsResponse{Event: e}, nil
}

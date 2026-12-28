package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"

	pb "github.com/ioplane/georoute/api/gen/georoute/v1"
)

// WatchQuery selects events by country and type.
type WatchQuery struct {
	Country string
	Types   []string
}

func (q WatchQuery) request() (*pb.WatchEventsRequest, error) {
	req := &pb.WatchEventsRequest{Country: q.Country}
	for _, s := range q.Types {
		kind := pb.EventType(pb.EventType_value["EVENT_TYPE_"+strings.ToUpper(s)])
		if kind == 0 || strings.ToLower(kind.String()) != "event_type_"+s || slices.Contains(req.GetTypes(), kind) {
			return nil, ErrInput
		}
		req.Types = append(req.Types, kind)
	}

	return req, nil
}

// Watch limits signing and the handshake to setupTimeout, then streams until ctx or the server closes.
func (c *Client) Watch(ctx context.Context, setupTimeout time.Duration, q WatchQuery, emit func(Result) error) error {
	if c.web != nil || emit == nil || q.Country != "" && !ValidCountry(q.Country) {
		return ErrInput
	}
	req, err := q.request()
	if err != nil {
		return err
	}
	const method = pb.ControlPlaneService_WatchEvents_FullMethodName
	body, err := (proto.MarshalOptions{Deterministic: true}).Marshal(req)
	if err != nil {
		return fmt.Errorf("encode watch: %w", err)
	}
	var setupDeadline time.Time
	setupCtx := ctx
	if setupTimeout > 0 {
		setupDeadline = time.Now().Add(setupTimeout)
		var cancelSetup context.CancelFunc
		setupCtx, cancelSetup = context.WithDeadline(ctx, setupDeadline)
		defer cancelSetup()
	}
	headers, err := c.id.headers(setupCtx, "POST "+method, body, "", c.trace)
	if setupCtx.Err() != nil {
		return fmt.Errorf("watch signing: %w", setupCtx.Err())
	}
	if err != nil {
		return err
	}
	streamCtx, cancelStream := context.WithCancelCause(ctx)
	defer cancelStream(nil)
	streamCtx = metadata.NewOutgoingContext(streamCtx, metadata.New(headers))
	stream, err := c.openWatch(streamCtx, setupDeadline, cancelStream, body)
	if err != nil {
		return err
	}
	return receiveEvents(streamCtx, stream, emit)
}

func (c *Client) openWatch(streamCtx context.Context, setupDeadline time.Time,
	cancelStream context.CancelCauseFunc, body []byte,
) (grpc.ClientStream, error) {
	const method = pb.ControlPlaneService_WatchEvents_FullMethodName
	var timer *time.Timer
	if !setupDeadline.IsZero() {
		timer = time.AfterFunc(time.Until(setupDeadline), func() {
			cancelStream(context.DeadlineExceeded)
		})
	}
	stream, err := c.conn.NewStream(streamCtx, &grpc.StreamDesc{StreamName: "WatchEvents", ServerStreams: true}, method)
	if err == nil {
		err = stream.SendMsg(body)
	}
	if err == nil {
		err = stream.CloseSend()
	}
	if err == nil {
		_, err = stream.Header()
	}
	if timer != nil && !timer.Stop() {
		<-streamCtx.Done()
	}
	if cause := context.Cause(streamCtx); cause != nil {
		return nil, fmt.Errorf("watch: %w", cause)
	}
	if err != nil {
		return nil, rpcFailure(err)
	}
	return stream, nil
}

func receiveEvents(ctx context.Context, stream grpc.ClientStream, emit func(Result) error) error {
	for {
		msg := &pb.WatchEventsResponse{}
		if err := stream.RecvMsg(msg); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return watchError(ctx, err)
		}
		event := msg.GetEvent()
		if !validUUID(event.GetEventId()) || !validPayload(event) || !event.GetOccurredAt().IsValid() {
			return ErrResponse
		}
		r, e := rpcResult(msg)
		if e != nil {
			return e
		}
		if e = emit(r); e != nil {
			return e
		}
	}
}

func validPayload(event *pb.Event) bool {
	switch event.GetType() {
	case pb.EventType_EVENT_TYPE_CYCLE:
		return validCycle(event.GetRun())
	case pb.EventType_EVENT_TYPE_BREAKER:
		return event.GetBreaker() != nil
	case pb.EventType_EVENT_TYPE_TARGET:
		return event.GetTarget() != nil
	case pb.EventType_EVENT_TYPE_KEY:
		return event.GetKey() != nil
	default:
		return false
	}
}

func validCycle(r *pb.Run) bool {
	if reason := r.GetFailureReason(); reason != 0 {
		if pb.ErrorReason_name[int32(reason)] == "" ||
			(r.GetState() != pb.RunState_RUN_STATE_BLOCKED && r.GetState() != pb.RunState_RUN_STATE_FAILED) {
			return false
		}
	}
	return validUUID(r.GetRunId()) && ValidCountry(r.GetCountry()) && r.GetAcceptedAt().IsValid() &&
		pb.TargetKind_name[int32(r.GetTarget())] != "" && r.GetTarget() != 0 &&
		pb.RunState_name[int32(r.GetState())] != "" && r.GetState() != 0 &&
		(r.GetStartedAt() == nil || r.GetStartedAt().IsValid()) &&
		(r.GetFinishedAt() == nil || r.GetFinishedAt().IsValid())
}

func watchError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("watch: %w", ctx.Err())
	}
	return rpcFailure(err)
}

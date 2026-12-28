package controlplane

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	pb "github.com/ioplane/georoute/api/gen/georoute/v1"
	"github.com/ioplane/georoute/internal/controlplane/auth"
)

type rawCodec struct{}

func (rawCodec) Name() string { return "proto" }
func (rawCodec) Marshal(v any) (mem.BufferSlice, error) {
	b, ok := v.([]byte)
	if !ok {
		return nil, problem(auth.ReasonInternal)
	}
	return mem.BufferSlice{mem.SliceBuffer(b)}, nil
}

func (rawCodec) Unmarshal(data mem.BufferSlice, v any) error {
	dst, ok := v.(*[]byte)
	if !ok {
		return problem(auth.ReasonInternal)
	}
	*dst = data.Materialize()
	return nil
}

const rpcPrefix = "/georoute.v1.ControlPlaneService/"

func (s *GRPCServer) handle(_ any, stream grpc.ServerStream) error {
	method, found := grpc.MethodFromServerStream(stream)
	name, ok := strings.CutPrefix(method, rpcPrefix)
	op := auth.Operation("georoute.v1.ControlPlaneService." + name)
	if _, known := auth.PolicyFor(op); !found || !ok || !known {
		return transportError(status.New(codes.Unimplemented, "unknown method"))
	}
	md, present := metadata.FromIncomingContext(stream.Context())
	id := uuid.NewString()
	if !present {
		return transportError(rpcError(id, problem(auth.ReasonAuthenticationFailed)))
	}
	parent := strings.Join(md.Get("traceparent"), ",")
	if !validTrace(parent) {
		parent = "00-" + strings.ReplaceAll(id, "-", "") + "-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16] + "-00"
	}
	ctx, logger := s.svc.hooks.trace(stream.Context(), parent)
	if err := stream.SetHeader(metadata.Pairs("x-request-id", id, "traceparent", parent)); err != nil {
		return transportError(rpcError(id, err))
	}
	req := auth.AuthRequest{
		Headers: md, WireProtocol: auth.WireProtocolGRPCProtobuf, Operation: op,
		SignedOperation: "POST " + method, RequestID: id,
	}
	deadline, cancel := context.WithTimeout(ctx, unaryTimeout)
	defer cancel()
	received := make(chan error, 1)
	s.active.Go(func() { received <- receiveRPC(ctx, &req.Body) })
	select {
	case <-deadline.Done():
		return transportError(rpcError(id, deadline.Err()))
	case err := <-received:
		if err != nil {
			return transportError(rpcError(id, err))
		}
	}
	logger.InfoContext(ctx, "control request", "operation", op, "request_id", id)
	decode := func() (Input, error) { return decodeRPC(op, req.Body) }
	if op == auth.OpWatchEvents {
		return s.watch(ctx, stream, req, decode)
	}
	return s.reply(deadline, stream, req, decode)
}

func (s *GRPCServer) reply(ctx context.Context, stream grpc.ServerStream, req auth.AuthRequest, decode Decode) error {
	id := req.RequestID
	res, err := s.svc.unary(ctx, &s.active, req, decode, rpcEncoder(req.Operation, id))
	if err != nil || ctx.Err() != nil {
		return transportError(rpcError(id, errors.Join(err, ctx.Err())))
	}
	if res.Status != int(codes.OK) {
		st := status.New(codes.Internal, "").Proto()
		if proto.Unmarshal(res.Body, st) != nil || int(st.GetCode()) != res.Status {
			return transportError(rpcError(id, problem(auth.ReasonInternal)))
		}
		return transportError(status.FromProto(st))
	}
	if err = stream.SendMsg(res.Body); err != nil {
		return transportError(rpcError(id, err))
	}
	return nil
}

// A wrapped gRPC status would change the public message on replay.
func transportError(st *status.Status) error {
	return st.Err() //nolint:wrapcheck // Preserve the exact wire status.
}

func validTrace(parent string) bool {
	p := tracePattern.FindStringSubmatch(parent)
	return p != nil && strings.Trim(p[1], "0") != "" && strings.Trim(p[2], "0") != ""
}

func rpcError(id string, err error) *status.Status {
	e := failure(err)
	code, ok := e.GRPCCode()
	if !ok {
		code, e = codes.Internal, problem(auth.ReasonInternal)
	}
	detail := &pb.ErrorDetail{Reason: wireReason(e.Reason), RequestId: id}
	if code == codes.InvalidArgument {
		for _, v := range e.Problem(id).Errors {
			detail.Errors = append(detail.Errors, &pb.FieldViolation{
				Field: v.Field, Code: string(v.Code),
				Message: "invalid request field",
			})
		}
		if len(detail.GetErrors()) == 0 {
			detail.Errors = []*pb.FieldViolation{{
				Field: "request", Code: string(auth.ViolationInvalidValue),
				Message: "invalid request",
			}}
		}
	}
	st, err := status.New(code, string(e.Reason)).WithDetails(detail)
	if err != nil {
		return status.New(codes.Internal, string(auth.ReasonInternal))
	}
	return st
}

func rpcEncoder(op auth.Operation, id string) Encode {
	return func(v any, err error) (auth.StoredResponse, error) {
		var res auth.StoredResponse
		var msg proto.Message
		if err == nil {
			msg, err = rpcResponse(op, v)
		}
		if err != nil {
			st := rpcError(id, err)
			res.Status, msg = int(st.Code()), st.Proto()
		}
		res.Body, err = proto.MarshalOptions{Deterministic: true}.Marshal(msg)
		if err != nil {
			return auth.StoredResponse{}, operationError(err)
		}
		if len(res.Body) > maxResponse {
			return auth.StoredResponse{}, problem(auth.ReasonResourceExhausted)
		}
		return res, nil
	}
}

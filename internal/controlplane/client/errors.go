package client

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/ioplane/georoute/api/gen/georoute/v1"
)

// Exit statuses are shared by local and remote operations.
const (
	Runtime     = 1
	Input       = 2
	Denied      = 3
	Conflict    = 4
	Interrupted = 5
)

var (
	// ErrInput signals invalid command settings.
	ErrInput = errors.New("invalid configuration or request")
	// ErrAuth indicates a missing or rejected key.
	ErrAuth = errors.New("signing key unavailable or signing denied")
	// ErrResponse indicates an invalid server reply.
	ErrResponse = errors.New("invalid server response")
)

// CommandError is a machine-readable command error.
type CommandError struct {
	Message string `json:"message"`
	Reason  string `json:"reason"`
	Code    int    `json:"code"`
}

func (f *CommandError) Error() string { return f.Message }

// Classify maps errors without discarding server reasons.
func Classify(err error) CommandError {
	var f *CommandError
	switch {
	case err == nil:
		return CommandError{}
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return CommandError{Code: Interrupted, Message: err.Error(), Reason: "INTERRUPTED"}
	case errors.As(err, &f):
		return *f
	case errors.Is(err, ErrInput):
		return CommandError{Code: Input, Message: err.Error(), Reason: "INVALID_ARGUMENT"}
	case errors.Is(err, ErrAuth):
		return CommandError{Code: Denied, Message: err.Error(), Reason: "AUTHENTICATION_FAILED"}
	default:
		return CommandError{Code: Runtime, Message: err.Error(), Reason: "RUNTIME"}
	}
}

func httpCode(code int) int {
	switch code {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return Input
	case http.StatusUnauthorized, http.StatusForbidden:
		return Denied
	case http.StatusNotFound, http.StatusConflict, http.StatusPreconditionFailed:
		return Conflict
	case http.StatusRequestTimeout, http.StatusGatewayTimeout:
		return Interrupted
	default:
		return Runtime
	}
}

func rpcFailure(err error) error {
	s := status.Convert(err)
	f := &CommandError{Code: Runtime, Message: s.Message(), Reason: s.Code().String()}
	switch s.Code() {
	case codes.OK, codes.Unknown, codes.ResourceExhausted, codes.Unimplemented,
		codes.Internal, codes.Unavailable, codes.DataLoss:
		f.Code = Runtime
	case codes.InvalidArgument, codes.OutOfRange:
		f.Code = Input
	case codes.Unauthenticated, codes.PermissionDenied:
		f.Code = Denied
	case codes.NotFound, codes.AlreadyExists, codes.Aborted, codes.FailedPrecondition:
		f.Code = Conflict
	case codes.DeadlineExceeded, codes.Canceled:
		f.Code = Interrupted
	}
	for _, d := range s.Details() {
		if detail, ok := d.(*pb.ErrorDetail); ok {
			f.Reason = strings.TrimPrefix(detail.GetReason().String(), "ERROR_REASON_")
		}
	}
	return f
}

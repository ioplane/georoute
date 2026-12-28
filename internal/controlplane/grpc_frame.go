package controlplane

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"io"

	"google.golang.org/grpc"
	grpcgzip "google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/mem"

	"github.com/ioplane/georoute/internal/controlplane/auth"
)

// RecvMsg commits a bare status on overflow. Read the envelope first so the
// handler can attach ErrorDetail. Recheck this interface on grpc-go upgrades.
type frameReader interface {
	ReadMessageHeader(header []byte) error
	Read(n int) (mem.BufferSlice, error)
	RecvCompress() string
}

func receiveRPC(ctx context.Context, dst *[]byte) error {
	reader, ok := grpc.ServerTransportStreamFromContext(ctx).(frameReader)
	if !ok {
		return problem(auth.ReasonUnavailable)
	}
	var header [5]byte
	if err := reader.ReadMessageHeader(header[:]); err != nil || header[0] > 1 {
		return invalid("body", auth.ViolationInvalidFormat)
	}
	size := binary.BigEndian.Uint32(header[1:])
	if size > auth.MaxBodyBytes {
		return problem(auth.ReasonPayloadTooLarge)
	}
	buffers, err := reader.Read(int(size))
	if err != nil {
		return invalid("body", auth.ViolationInvalidFormat)
	}
	defer buffers.Free()
	if header[0] == 0 {
		err = rawCodec{}.Unmarshal(buffers, dst)
	} else {
		err = expandRPC(reader.RecvCompress(), buffers, dst)
	}
	if err != nil {
		return err
	}
	// Every method, including WatchEvents, accepts exactly one request.
	if err = reader.ReadMessageHeader(header[:]); !errors.Is(err, io.EOF) {
		return invalid("body", auth.ViolationInvalidFormat)
	}
	return nil
}

func expandRPC(name string, buffers mem.BufferSlice, dst *[]byte) error {
	if name != grpcgzip.Name {
		return invalid("body", auth.ViolationInvalidFormat)
	}
	r, err := gzip.NewReader(bytes.NewReader(buffers.Materialize()))
	if err != nil {
		return invalid("body", auth.ViolationInvalidFormat)
	}
	data, err := io.ReadAll(io.LimitReader(r, auth.MaxBodyBytes+1))
	if closeErr := r.Close(); err != nil || closeErr != nil {
		return invalid("body", auth.ViolationInvalidFormat)
	}
	if len(data) > auth.MaxBodyBytes {
		return problem(auth.ReasonPayloadTooLarge)
	}
	*dst = data
	return nil
}

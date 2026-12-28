package client

import (
	"errors"
	"net/http"
	"testing"

	pb "github.com/ioplane/georoute/api/gen/georoute/v1"
)

func TestRunFailureReason(t *testing.T) {
	const run = `{"run_id":"` + idemID + `","country":"UZ","target":"frr","state":"failed","dry_run":false,"accepted_at":"2026-12-28T12:00:00Z"`
	for _, suffix := range []string{`}`, `,"failure_reason":"INTERNAL"}`} {
		if _, err := decodeHTTP(http.StatusOK, []byte(run+suffix), &pb.GetRunResponse{}); err != nil {
			t.Fatal(err)
		}
	}
	for _, reason := range []string{`""`, `"BOGUS"`, "null", "42", "false", "{}", "[]"} {
		body := run + `,"failure_reason":` + reason + `}`
		if _, err := decodeHTTP(http.StatusOK, []byte(body), &pb.GetRunResponse{}); !errors.Is(err, ErrResponse) {
			t.Errorf("failure_reason %q: got %v, want ErrResponse", reason, err)
		}
	}
}

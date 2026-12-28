package gobgp

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"

	"github.com/ioplane/georoute/internal/fsio"
)

//nolint:govet // Keep the shared wire attributes embedded before record fields.
type header struct {
	Attributes

	Record   string   `json:"record"`
	Policies []string `json:"policies"`
}

//nolint:govet // Keep the shared policy embedded before the record field.
type policyRecord struct {
	PolicyGroup

	Record string `json:"record"`
}

type trailer struct {
	Record        string `json:"record"`
	SHA256        string `json:"sha256"`
	Counts        Totals `json:"counts"`
	PolicyRecords int    `json:"policy_records"`
}

func canonical(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("encode feed: %w", err)
	}
	value := jsontext.Value(raw)
	if err = value.Canonicalize(); err != nil {
		return nil, fmt.Errorf("canonical feed: %w", err)
	}
	return value, nil
}

// RenderFeedV2JSON returns the signed payload without the file's final LF.
func RenderFeedV2JSON(f *FeedV2) ([]byte, error) {
	if err := VerifyFeedV2(f); err != nil {
		return nil, err
	}
	data, err := canonical(f)
	if len(data) >= maxFeedBytes {
		return nil, fmt.Errorf("%w: JSON size", ErrFeed)
	}
	return data, err
}

// ParseFeedV2JSON accepts JSON whitespace but requires the exact typed field set.
func ParseFeedV2JSON(data []byte) (*FeedV2, error) {
	if len(data) > maxFeedBytes {
		return nil, fmt.Errorf("%w: JSON size", ErrFeed)
	}
	var f FeedV2
	// Decode original integer tokens before JCS can normalize fractions or exponents.
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFeed, err)
	}
	raw := jsontext.Value(bytes.Clone(data))
	if err := raw.Canonicalize(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFeed, err)
	}
	want, err := canonical(&f)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(raw, want) {
		return nil, fmt.Errorf("%w: unexpected or missing JSON field", ErrFeed)
	}
	if err = VerifyFeedV2(&f); err != nil {
		return nil, err
	}
	return &f, nil
}

func appendRecord(buf *bytes.Buffer, record any) error {
	data, err := canonical(record)
	if err != nil {
		return err
	}
	if buf.Len()+len(data) >= maxFeedBytes {
		return fmt.Errorf("%w: NDJSON size", ErrFeed)
	}
	buf.Write(data)
	buf.WriteByte('\n')
	return nil
}

// RenderFeedV2NDJSON checksums the framing with a trailer digest over all preceding bytes.
func RenderFeedV2NDJSON(f *FeedV2) ([]byte, error) {
	if err := VerifyFeedV2(f); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	h := header{Attributes: f.Attributes, Record: "header"}
	for _, g := range f.Policies {
		h.Policies = append(h.Policies, g.Policy)
	}
	if err := appendRecord(&buf, h); err != nil {
		return nil, err
	}
	for _, g := range f.Policies {
		if err := appendRecord(&buf, policyRecord{g, "policy"}); err != nil {
			return nil, err
		}
	}
	end := trailer{"trailer", fsio.HashSHA256Hex(buf.String()), f.Counts, len(f.Policies)}
	if err := appendRecord(&buf, end); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ParseFeedV2NDJSON reconstructs the complete canonical stream, including its trailer.
func ParseFeedV2NDJSON(data []byte) (*FeedV2, error) {
	const framing = 2
	if len(data) == 0 || len(data) > maxFeedBytes || data[len(data)-1] != '\n' ||
		bytes.Count(data, []byte{'\n'}) > maxPolicies+framing {
		return nil, fmt.Errorf("%w: NDJSON framing", ErrFeed)
	}
	lines := bytes.Split(data[:len(data)-1], []byte{'\n'})
	if len(lines) <= framing {
		return nil, fmt.Errorf("%w: incomplete stream", ErrFeed)
	}
	var h header
	var end trailer
	if err := json.Unmarshal(lines[0], &h); err != nil {
		return nil, fmt.Errorf("%w: header: %w", ErrFeed, err)
	}
	if err := json.Unmarshal(lines[len(lines)-1], &end); err != nil {
		return nil, fmt.Errorf("%w: trailer: %w", ErrFeed, err)
	}
	f := &FeedV2{Attributes: h.Attributes, Counts: end.Counts}
	for _, line := range lines[1 : len(lines)-1] {
		var record policyRecord
		if err := json.Unmarshal(line, &record); err != nil {
			return nil, fmt.Errorf("%w: policy: %w", ErrFeed, err)
		}
		f.Policies = append(f.Policies, record.PolicyGroup)
	}
	f.SHA256 = f.digest()
	want, err := RenderFeedV2NDJSON(f)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(want, data) {
		return nil, fmt.Errorf("%w: NDJSON records or digest", ErrFeed)
	}
	return f, nil
}

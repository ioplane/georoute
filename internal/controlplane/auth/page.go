package auth

import (
	"encoding/base64"
	"encoding/json/v2"
	"slices"
	"strings"
	"time"
)

type position struct {
	Time time.Time `json:"time"`
	ID   string    `json:"id"`
}

func (p position) compare(other position) int {
	if c := other.Time.Compare(p.Time); c != 0 {
		return c
	}

	return strings.Compare(other.ID, p.ID)
}

type cursor struct {
	Filter string   `json:"filter"`
	After  position `json:"after"`
}

type pageBuffer[T any] struct {
	token cursor
	order []position
	items []T
	limit int
	found bool
}

func pageError(reason ErrorReason, field string, code ViolationCode, message string) error {
	err := failure(reason)
	err.Violations = []FieldViolation{{Field: field, Code: code, Message: message}}

	return err
}

func malformedCursor() error {
	return pageError(ReasonCursorInvalid, "cursor", ViolationInvalidFormat, "cursor is malformed")
}

func newPage[T any](token string, limit, fallback, maximum int, filter []string) (*pageBuffer[T], error) {
	if limit == 0 {
		limit = fallback
	}
	if limit < 1 || limit > maximum {
		return nil, pageError(ReasonInvalidArgument, "limit", ViolationOutOfRange,
			"must be within permitted page size")
	}
	raw, err := json.Marshal(filter)
	if err != nil {
		return nil, failure(ReasonInvalidArgument)
	}
	p := &pageBuffer[T]{limit: limit, found: token == ""}
	digest := BodyDigestHex(raw)
	if token == "" {
		p.token.Filter = digest
	}
	if len(token) > MaxCursorBytes {
		return nil, pageError(ReasonCursorInvalid, "cursor", ViolationTooLong, "exceeds maximum cursor length")
	}
	if token != "" {
		b, decodeErr := base64.RawURLEncoding.Strict().DecodeString(token)
		if decodeErr != nil || base64.RawURLEncoding.EncodeToString(b) != token ||
			json.Unmarshal(b, &p.token, json.RejectUnknownMembers(true)) != nil ||
			p.token.Filter == "" || p.token.After.ID == "" || p.token.After.Time.IsZero() {
			return nil, malformedCursor()
		}
		if p.token.Filter != digest {
			return nil, pageError(ReasonCursorInvalid, "cursor", ViolationInvalidValue,
				"cursor does not match query filters")
		}
	}

	return p, nil
}

func (p *pageBuffer[T]) add(item T, stamp time.Time, id string) {
	pos := position{Time: stamp, ID: id}
	if p.token.After.ID != "" && pos.compare(p.token.After) <= 0 {
		p.found = p.found || pos.compare(p.token.After) == 0

		return
	}
	i, _ := slices.BinarySearchFunc(p.order, pos, position.compare)
	if i > p.limit {
		return
	}
	n := min(len(p.order)+1, p.limit+1)
	p.order = slices.Insert(p.order, i, pos)[:n]
	p.items = slices.Insert(p.items, i, item)[:n]
}

func (p *pageBuffer[T]) result() ([]T, string, error) {
	if !p.found {
		return nil, "", malformedCursor()
	}
	if len(p.items) <= p.limit {
		return p.items, "", nil
	}
	p.token.After = p.order[p.limit-1]
	b, err := json.Marshal(p.token)
	if err != nil {
		return nil, "", failure(ReasonInternal)
	}

	return p.items[:p.limit], base64.RawURLEncoding.EncodeToString(b), nil
}

// KeyPage lists public registry metadata including pending requests.
type KeyPage struct {
	NextCursor string
	Items      []KeyRecord
}

// ListKeys orders keys by creation time and breaks ties with the immutable request ID.
func (s *Store) ListKeys(limit int, token string) (KeyPage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed {
		return KeyPage{}, failure(ReasonUnavailable)
	}
	page, err := newPage[KeyRecord](token, limit, DefaultKeysLimit, MaxKeysLimit, []string{"keys"})
	if err != nil {
		return KeyPage{}, err
	}
	s.expire(s.options.Clock())
	for _, key := range s.state.Keys {
		page.add(key, key.CreatedAt, key.RequestID)
	}
	items, next, err := page.result()

	return KeyPage{Items: items, NextCursor: next}, err
}

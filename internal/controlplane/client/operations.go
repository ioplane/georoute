package client

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"golang.org/x/text/language"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	pb "github.com/ioplane/georoute/api/gen/georoute/v1"
)

// RunRequest selects one cycle.
type RunRequest struct {
	Country string `json:"country"`
	Target  string `json:"target"`
	Reason  string `json:"reason"`
	DryRun  bool   `json:"dry_run"`
}

// PrefixQuery selects a page of prefixes.
type PrefixQuery struct {
	Country, Family, Policy, Cursor string
	Limit                           uint32
}

var instance = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidCountry follows the server's ISO country validation.
func ValidCountry(v string) bool {
	r, err := language.ParseRegion(v)
	return err == nil && len(v) == 2 && r.String() == v && r.IsCountry() && !r.IsPrivateUse() && r.ISO3() != "ZZZ"
}
func validUUID(v string) bool { id, err := uuid.Parse(v); return err == nil && id.String() == v }
func target(s string) pb.TargetKind {
	if strings.Contains(s, "_") || s != strings.ToLower(s) {
		return 0
	}
	return pb.TargetKind(pb.TargetKind_value["TARGET_KIND_"+strings.ToUpper(strings.ReplaceAll(s, "-", "_"))])
}

func family(s string) pb.AddressFamily {
	if s != strings.ToLower(s) {
		return 0
	}
	return pb.AddressFamily(pb.AddressFamily_value["ADDRESS_FAMILY_"+strings.ToUpper(s)])
}

func policy(s string) pb.PolicyGroup {
	if s != strings.ToLower(s) {
		return 0
	}
	return pb.PolicyGroup(pb.PolicyGroup_value["POLICY_GROUP_"+strings.ToUpper(s)])
}

func query(pairs ...string) string {
	q := url.Values{}
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			q.Set(pairs[i], pairs[i+1])
		}
	}
	if len(q) == 0 {
		return ""
	}
	return "?" + q.Encode()
}

// Health calls GetHealth on the selected transport.
func (c *Client) Health(ctx context.Context) (Result, error) {
	return c.invoke(ctx, call{
		method: pb.ControlPlaneService_GetHealth_FullMethodName,
		path:   "/v1/health",
		in:     &pb.GetHealthRequest{},
		out:    &pb.GetHealthResponse{},
	})
}

// Status calls GetStatus on the selected transport.
func (c *Client) Status(ctx context.Context, country string) (Result, error) {
	return c.invoke(ctx, call{
		method: pb.ControlPlaneService_GetStatus_FullMethodName,
		path:   "/v1/status" + query("country", country),
		in:     &pb.GetStatusRequest{Country: country},
		out:    &pb.GetStatusResponse{},
	})
}

// WhoAmI calls GetPrincipal on the selected transport.
func (c *Client) WhoAmI(ctx context.Context) (Result, error) {
	return c.invoke(ctx, call{
		method: pb.ControlPlaneService_GetPrincipal_FullMethodName,
		path:   "/v1/auth/whoami",
		in:     &pb.GetPrincipalRequest{},
		out:    &pb.GetPrincipalResponse{},
	})
}

// StartRun calls StartRun on the selected transport.
func (c *Client) StartRun(ctx context.Context, v RunRequest, key string) (Result, error) {
	if !validUUID(key) {
		return nil, ErrInput
	}
	body, err := json.Marshal(v)
	if err != nil {
		return nil, ErrInput
	}
	return runResult(c.invoke(ctx, call{
		method: pb.ControlPlaneService_StartRun_FullMethodName,
		path:   "/v1/runs",
		in:     &pb.StartRunRequest{Country: v.Country, Target: target(v.Target), DryRun: v.DryRun, Reason: v.Reason},
		out:    &pb.StartRunResponse{}, key: key, body: body,
	}))
}

// GetRun calls GetRun on the selected transport.
func (c *Client) GetRun(ctx context.Context, id string) (Result, error) {
	if !validUUID(id) {
		return nil, ErrResponse
	}
	return runResult(c.invoke(ctx, call{
		method: pb.ControlPlaneService_GetRun_FullMethodName,
		path:   "/v1/runs/" + id,
		in:     &pb.GetRunRequest{RunId: id},
		out:    &pb.GetRunResponse{},
	}))
}

func runResult(r Result, err error) (Result, error) {
	if err != nil {
		return nil, err
	}
	id, ok := r["run_id"].(string)
	if !ok || !validUUID(id) {
		return nil, ErrResponse
	}
	state, ok := r["state"].(string)
	if !ok || !validState(state) {
		return nil, ErrResponse
	}
	return r, nil
}

func validState(state string) bool {
	switch state {
	case "accepted", "running", "succeeded", "blocked", failedState:
		return true
	default:
		return false
	}
}

// Prefixes calls ListPrefixes on the selected transport.
func (c *Client) Prefixes(ctx context.Context, p PrefixQuery) (Result, error) {
	if p.Family == "all" {
		p.Family = ""
	}
	q := query("country", p.Country, "family", p.Family, "policy", p.Policy,
		"limit", strconv.FormatUint(uint64(p.Limit), 10), "cursor", p.Cursor)
	return c.invoke(ctx, call{
		method: pb.ControlPlaneService_ListPrefixes_FullMethodName,
		path:   "/v1/prefixes" + q,
		in: &pb.ListPrefixesRequest{
			Country: p.Country, Family: family(p.Family), Policy: policy(p.Policy),
			Limit: p.Limit, Cursor: p.Cursor,
		},
		out: &pb.ListPrefixesResponse{},
	})
}

// BreakerList calls ListBreakerBaselines on the selected transport.
func (c *Client) BreakerList(ctx context.Context, country, kind string) (Result, error) {
	return c.invoke(ctx, call{
		method: pb.ControlPlaneService_ListBreakerBaselines_FullMethodName,
		path:   "/v1/breaker/baselines" + query("country", country, "target", kind),
		in:     &pb.ListBreakerBaselinesRequest{Country: country, Target: target(kind)},
		out:    &pb.ListBreakerBaselinesResponse{},
	})
}

// BreakerShow calls GetBreakerBaseline on the selected transport.
func (c *Client) BreakerShow(ctx context.Context, key string) (Result, error) {
	k, err := parseBreakerKey(key)
	if err != nil {
		return nil, err
	}
	return c.invoke(ctx, call{
		method: pb.ControlPlaneService_GetBreakerBaseline_FullMethodName,
		path:   "/v1/breaker/baselines/" + key,
		in:     &pb.GetBreakerBaselineRequest{Key: k}, out: &pb.GetBreakerBaselineResponse{},
	})
}

func parseBreakerKey(key string) (*pb.BreakerKey, error) {
	parts := strings.Split(key, "/")
	if len(parts) != 5 || !ValidCountry(parts[0]) || target(parts[1]) == 0 || !instance.MatchString(parts[2]) ||
		family(parts[3]) == 0 || policy(parts[4]) == 0 {
		return nil, ErrInput
	}
	k := &pb.BreakerKey{
		Country: parts[0], Target: target(parts[1]), Instance: parts[2],
		Family: family(parts[3]), Policy: policy(parts[4]),
	}
	return k, nil
}

// TargetsList calls ListTargets on the selected transport.
func (c *Client) TargetsList(ctx context.Context) (Result, error) {
	return c.invoke(ctx, call{
		method: pb.ControlPlaneService_ListTargets_FullMethodName,
		path:   "/v1/targets",
		in:     &pb.ListTargetsRequest{},
		out:    &pb.ListTargetsResponse{},
	})
}

// TargetsShow calls GetTarget on the selected transport.
func (c *Client) TargetsShow(ctx context.Context, kind string) (Result, error) {
	if target(kind) == 0 {
		return nil, ErrInput
	}
	return c.invoke(ctx, call{
		method: pb.ControlPlaneService_GetTarget_FullMethodName,
		path:   "/v1/targets/" + kind,
		in:     &pb.GetTargetRequest{Target: target(kind)},
		out:    &pb.GetTargetResponse{},
	})
}

func unwrap(msg proto.Message) proto.Message {
	switch v := msg.(type) {
	case interface{ GetOverride() *pb.BreakerOverride }:
		return v.GetOverride()
	case interface{ GetKey() *pb.Key }:
		return v.GetKey()
	case interface{ GetRun() *pb.Run }:
		return v.GetRun()
	case *pb.WatchEventsResponse:
		return v.GetEvent()
	case *pb.GetTargetResponse:
		return v.GetTarget()
	case *pb.GetBreakerBaselineResponse:
		return v.GetBaseline()
	default:
		return msg
	}
}

func rpcResult(msg proto.Message) (Result, error) {
	out := msg
	msg = unwrap(msg)
	validate := adminSchema(out) != nil
	if !msg.ProtoReflect().IsValid() {
		return nil, ErrResponse
	}
	b, err := (protojson.MarshalOptions{UseProtoNames: true, EmitDefaultValues: !validate}).Marshal(msg)
	if err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	var result map[string]any
	if json.Unmarshal(b, &result) != nil {
		return nil, ErrResponse
	}
	normalize(result, "")
	if validate {
		switch out.(type) {
		case *pb.ListKeysResponse, *pb.ListAuditRecordsResponse:
			if result["next_cursor"] == nil {
				result["next_cursor"] = ""
			}
			if result["items"] == nil {
				result["items"] = []any{}
			}
		}
		raw, e := json.Marshal(result)
		if e != nil || !validResponse(out, raw) {
			return nil, ErrResponse
		}
	}
	return result, nil
}

func normalize(value any, field string) any {
	switch v := value.(type) {
	case map[string]any:
		if v["wire_protocol"] == "WIRE_PROTOCOL_LOCAL" && v["key_id"] == nil {
			v["key_id"] = ""
		}
		for k, item := range v {
			if (k == "failure_reason" || k == "error_reason") && item == "ERROR_REASON_UNSPECIFIED" ||
				k == "override_state" && item == "OVERRIDE_STATE_UNSPECIFIED" {
				delete(v, k)
				continue
			}
			if k == reasonField && v["record_id"] != nil {
				continue
			}
			v[k] = normalize(item, k)
		}
	case []any:
		for i, item := range v {
			v[i] = normalize(item, field)
		}
	case string:
		return normalizeEnum(v, field)
	}
	return value
}

func normalizeEnum(v, field string) string {
	if field == "state" {
		for _, p := range []string{"OVERRIDE_STATE_", "KEY_STATE_"} {
			if suffix, ok := strings.CutPrefix(v, p); ok {
				return strings.ToLower(suffix)
			}
		}
	}
	prefix := map[string]string{
		"role": "ROLE_", "outcome": "AUDIT_OUTCOME_", "wire_protocol": "WIRE_PROTOCOL_",
		"error_reason": "ERROR_REASON_", "type": "EVENT_TYPE_", "override_state": "OVERRIDE_STATE_",
		"state": "RUN_STATE_", "target": "TARGET_KIND_", "family": "ADDRESS_FAMILY_",
		"policy": "POLICY_GROUP_", "mode": "TARGET_MODE_", "roles": "ROLE_", "auth_scheme": "AUTH_SCHEME_",
		reasonField: "BREAKER_REASON_", "failure_reason": "ERROR_REASON_",
	}[field]
	if prefix != "" {
		s := strings.TrimPrefix(v, prefix)
		if field == "failure_reason" || field == "error_reason" {
			return s
		}
		if field == reasonField {
			return strings.ToLower(s)
		}
		return strings.ReplaceAll(strings.ToLower(s), "_", "-")
	}
	return v
}

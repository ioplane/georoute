package client

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/ioplane/georoute/api/gen/georoute/v1"
)

const maxItems = 1000

var (
	responseName     = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,63}$")
	responseAudience = regexp.MustCompile("^[ -~]{1,253}$")
	cursorPattern    = regexp.MustCompile("^[A-Za-z0-9_-]{0,512}$")
	digestPattern    = regexp.MustCompile("^[0-9a-f]{64}$")
	countPattern     = regexp.MustCompile("^[1-9][0-9]{0,38}$")
	ratioPattern     = regexp.MustCompile("^[0-9]+/[1-9][0-9]*$")
)

type timestamp string

func (t *timestamp) UnmarshalJSON(data []byte) error {
	var raw string
	if json.Unmarshal(data, &raw) != nil {
		return ErrResponse
	}
	const layout = "2006-01-02T15:04:05Z"
	if _, err := time.Parse(layout, raw); err != nil || len(raw) != len(layout) {
		return ErrResponse
	}
	*t = timestamp(raw)
	return nil
}

// Use pointers for required fields whose zero value is valid.
type healthResponse struct {
	Live      *bool     `json:"live"`
	Ready     *bool     `json:"ready"`
	CheckedAt timestamp `json:"checked_at"`
}

func (h healthResponse) valid() bool { return h.Live != nil && h.Ready != nil && h.CheckedAt != "" }

type principalResponse struct {
	Principal string   `json:"principal"`
	KeyID     string   `json:"key_id"`
	Scheme    string   `json:"auth_scheme"`
	Audience  string   `json:"audience"`
	Roles     []string `json:"roles"`
}

func (p principalResponse) valid() bool {
	return responseName.MatchString(p.Principal) && responseName.MatchString(p.KeyID) &&
		responseAudience.MatchString(p.Audience) && (p.Scheme == signatureScheme || p.Scheme == macScheme) &&
		len(p.Roles) == 1 && slices.Contains([]string{"viewer", "operator", approverRole, "auditor", adminRole}, p.Roles[0])
}

type runResponse struct {
	Accepted      timestamp      `json:"accepted_at"`
	Started       timestamp      `json:"started_at"`
	Finished      timestamp      `json:"finished_at"`
	Country       string         `json:"country"`
	Target        string         `json:"target"`
	State         string         `json:"state"`
	DryRun        *bool          `json:"dry_run"`
	IPv4          *uint32        `json:"ipv4_prefixes"`
	IPv6          *uint32        `json:"ipv6_prefixes"`
	ID            string         `json:"run_id"`
	FailureReason jsontext.Value `json:"failure_reason"`
}

func (r runResponse) valid() bool {
	return validUUID(r.ID) && ValidCountry(r.Country) && target(r.Target) != 0 && r.DryRun != nil &&
		r.Accepted != "" && validState(r.State) && r.validFailureReason()
}

func (r runResponse) validFailureReason() bool {
	if len(r.FailureReason) == 0 {
		return true
	}
	var reason string
	return (r.State == failedState || r.State == "blocked") && r.FailureReason.Kind() == '"' &&
		json.Unmarshal(r.FailureReason, &reason) == nil && reason != "" && pb.ErrorReason_value["ERROR_REASON_"+reason] != 0
}

type targetResponse struct {
	LastCommit timestamp    `json:"last_commit_at"`
	LastRun    *runResponse `json:"last_run"`
	Country    string       `json:"country"`
	Target     string       `json:"target"`
	Instance   string       `json:"instance"`
	Mode       string       `json:"mode"`
}

func (t targetResponse) valid() bool {
	return ValidCountry(t.Country) && target(t.Target) != 0 && instance.MatchString(t.Instance) &&
		(t.Mode == "apply" || t.Mode == "render") && (t.LastRun == nil || t.LastRun.valid())
}

type countryResponse struct {
	LastSuccess timestamp        `json:"last_success_at"`
	LastRun     *runResponse     `json:"last_run"`
	Country     string           `json:"country"`
	IPv4        *uint32          `json:"ipv4_prefixes"`
	IPv6        *uint32          `json:"ipv6_prefixes"`
	Ready       *bool            `json:"ready"`
	Targets     []targetResponse `json:"targets"`
}

func (s countryResponse) valid() bool {
	return ValidCountry(s.Country) && s.Ready != nil && s.IPv4 != nil && s.IPv6 != nil &&
		(s.LastRun == nil || s.LastRun.valid()) && validItems(s.Targets, maxItems)
}

type prefixResponse struct {
	Prefix string `json:"prefix"`
	Family string `json:"family"`
	Policy string `json:"policy"`
}

func (p prefixResponse) valid() bool {
	cidr, err := netip.ParsePrefix(p.Prefix)
	return err == nil && cidr.Bits() > 0 && !cidr.Addr().Is4In6() && cidr.Masked().String() == p.Prefix &&
		family(p.Family) != 0 && cidr.Addr().Is4() == (p.Family == "ipv4") && policy(p.Policy) != 0
}

type prefixPage struct {
	Cursor *string          `json:"next_cursor"`
	ID     string           `json:"run_id"`
	Items  []prefixResponse `json:"items"`
}

func (p prefixPage) valid() bool {
	return p.Cursor != nil && cursorPattern.MatchString(*p.Cursor) && validUUID(p.ID) && validItems(p.Items, maxItems)
}

type decisionResponse struct {
	Allowed    *bool          `json:"allowed"`
	Overridden *bool          `json:"overridden"`
	Drop       optionalString `json:"drop_ratio"`
	Churn      optionalString `json:"churn_ratio"`
	Reason     string         `json:"reason"`
	Candidate  string         `json:"candidate_sha256"`
	Decided    timestamp      `json:"decided_at"`
}

func (d decisionResponse) valid() bool {
	return d.Allowed != nil && d.Overridden != nil && d.Decided != "" && digestPattern.MatchString(d.Candidate) &&
		d.Reason == strings.ToLower(d.Reason) && pb.BreakerReason_value["BREAKER_REASON_"+strings.ToUpper(d.Reason)] != 0 &&
		(d.Drop == "" || validRatio(string(d.Drop))) && (d.Churn == "" || validRatio(string(d.Churn)))
}

func validRatio(v string) bool {
	const maxRatio = 128
	return len(v) <= maxRatio && ratioPattern.MatchString(v)
}

type baselineResponse struct {
	Decision   *decisionResponse `json:"last_decision"`
	Count      optionalString    `json:"addr_count"`
	Digest     optionalString    `json:"cover_sha256"`
	Recorded   timestamp         `json:"recorded_at"`
	Key        breakerKey        `json:"key"`
	Thresholds struct {
		Age   *uint32        `json:"max_baseline_age_seconds"`
		Churn optionalString `json:"max_churn_ratio"`
		Drop  string         `json:"max_drop_ratio"`
	} `json:"thresholds"`
}

func (b baselineResponse) valid() bool {
	if b.Decision != nil && !b.Decision.valid() || b.Count != "" && !countPattern.MatchString(string(b.Count)) ||
		b.Digest != "" && !digestPattern.MatchString(string(b.Digest)) {
		return false
	}
	k, t := b.Key, b.Thresholds
	return ValidCountry(k.Country) && target(k.Target) != 0 && instance.MatchString(k.Instance) &&
		family(k.Family) != 0 && policy(k.Policy) != 0 && t.Age != nil && validRatio(t.Drop) &&
		(t.Churn == "" || validRatio(string(t.Churn)))
}

type (
	responseSchema                 interface{ valid() bool }
	responseList[T responseSchema] struct {
		Items []T `json:"items"`
		limit int
	}
)

func validItems[T responseSchema](items []T, limit int) bool {
	if items == nil || len(items) > limit {
		return false
	}
	for _, item := range items {
		if !item.valid() {
			return false
		}
	}
	return true
}

func (l responseList[T]) valid() bool {
	return validItems(l.Items, l.limit)
}

func validResponse(out proto.Message, b []byte) bool {
	const maxCountries = 676
	schema := adminSchema(out)
	if schema != nil {
		return json.Unmarshal(b, schema, json.RejectUnknownMembers(true)) == nil && schema.valid()
	}
	switch out.(type) {
	case *pb.GetHealthResponse:
		schema = &healthResponse{}
	case *pb.GetPrincipalResponse:
		schema = &principalResponse{}
	case *pb.StartRunResponse, *pb.GetRunResponse:
		schema = &runResponse{}
	case *pb.GetTargetResponse:
		schema = &targetResponse{}
	case *pb.ListTargetsResponse:
		schema = &responseList[targetResponse]{limit: maxItems}
	case *pb.GetStatusResponse:
		schema = &responseList[countryResponse]{limit: maxCountries}
	case *pb.ListPrefixesResponse:
		schema = &prefixPage{}
	case *pb.GetBreakerBaselineResponse:
		schema = &baselineResponse{}
	case *pb.ListBreakerBaselinesResponse:
		schema = &responseList[baselineResponse]{limit: maxItems}
	default:
		return false
	}
	return json.Unmarshal(b, schema) == nil && schema.valid()
}

func adminSchema(out proto.Message) responseSchema {
	switch out.(type) {
	case *pb.ListKeysResponse:
		return &keyPage{}
	case *pb.ListAuditRecordsResponse:
		return &auditPage{}
	case *pb.RequestKeyResponse, *pb.ApproveKeyResponse, *pb.RevokeKeyResponse:
		return &keyResponse{}
	case *pb.RequestBreakerOverrideResponse, *pb.ApproveBreakerOverrideResponse:
		return &breakerOverrideResponse{}
	default:
		return nil
	}
}

type breakerKey struct {
	Country  string `json:"country"`
	Target   string `json:"target"`
	Instance string `json:"instance"`
	Family   string `json:"family"`
	Policy   string `json:"policy"`
}

// Omission leaves the zero value. Supplied strings must be nonempty.
type optionalString string

func (s *optionalString) UnmarshalJSON(data []byte) error {
	var value string
	if json.Unmarshal(data, &value) != nil || value == "" {
		return ErrResponse
	}
	*s = optionalString(value)
	return nil
}

type breakerOverrideResponse struct {
	ID        string         `json:"request_id"`
	Key       breakerKey     `json:"key"`
	Digest    string         `json:"candidate_sha256"`
	State     string         `json:"state"`
	Requester string         `json:"requested_by"`
	Reason    string         `json:"request_reason"`
	Requested timestamp      `json:"requested_at"`
	Expires   timestamp      `json:"expires_at"`
	Decider   optionalString `json:"decided_by"`
	Decision  optionalString `json:"decision_reason"`
	Decided   timestamp      `json:"decided_at"`
}

func (r breakerOverrideResponse) valid() bool {
	return validUUID(r.ID) && digestPattern.MatchString(r.Digest) && r.Key.valid() &&
		slices.Contains([]string{"pending", "approved", "rejected", "consumed", "expired"}, r.State) &&
		responseName.MatchString(r.Requester) &&
		validReason(r.Reason) &&
		r.Requested != "" &&
		r.Expires != "" &&
		(r.Decider == "" ||
			responseName.MatchString(string(r.Decider))) &&
		(r.Decision == "" ||
			validReason(string(r.Decision)))
}

func (k breakerKey) valid() bool {
	return ValidCountry(k.Country) && target(k.Target) != 0 && instance.MatchString(k.Instance) &&
		family(k.Family) != 0 && policy(k.Policy) != 0
}

type keyResponse struct {
	ID        optionalString `json:"key_id"`
	Request   optionalString `json:"request_id"`
	Principal string         `json:"principal"`
	Role      string         `json:"role"`
	Scheme    string         `json:"auth_scheme"`
	Public    optionalString `json:"public_key"`
	State     string         `json:"state"`
	Requester optionalString `json:"requested_by"`
	Approver  optionalString `json:"approved_by"`
	Created   timestamp      `json:"created_at"`
	Expires   timestamp      `json:"expires_at"`
	Revoked   timestamp      `json:"revoked_at"`
}

func (k keyResponse) valid() bool {
	if !responseName.MatchString(k.Principal) ||
		k.Principal == localAdmin ||
		role(k.Role) == 0 ||
		k.Created == "" ||
		k.Request != "" &&
			!validUUID(string(k.Request)) {
		return false
	}
	for _, s := range []optionalString{k.ID, k.Requester, k.Approver} {
		if s != "" && !responseName.MatchString(string(s)) {
			return false
		}
	}
	return k.validScheme() && k.validState()
}

func (k keyResponse) validScheme() bool {
	switch k.Scheme {
	case signatureScheme:
		if k.Public != "" && !ValidPublicKey(string(k.Public)) {
			return false
		}
	case macScheme:
		if k.Public != "" || k.Role == approverRole || k.Role == adminRole {
			return false
		}
	default:
		return false
	}
	return true
}

func (k keyResponse) validState() bool {
	switch k.State {
	case "pending", "expired":
		return k.Request != "" && k.Expires != "" && k.Revoked == ""
	case "active", "revoked":
		return k.ID != "" && k.Expires == "" && (k.Revoked == "" || k.State == "revoked")
	default:
		return false
	}
}

type auditRecordResponse struct {
	ID        string         `json:"record_id"`
	Recorded  timestamp      `json:"recorded_at"`
	Actor     string         `json:"actor"`
	Key       *string        `json:"key_id"`
	Action    optionalString `json:"action"`
	Operation string         `json:"operation"`
	Outcome   string         `json:"outcome"`
	Reason    optionalString `json:"reason"`
	Request   string         `json:"request_id"`
	Protocol  string         `json:"wire_protocol"`
	Resource  optionalString `json:"resource"`
	Error     jsontext.Value `json:"error_reason"`
}

var remoteOperation = regexp.MustCompile(`^georoute\.v1\.ControlPlaneService\.[A-Za-z]+$`)

func (a auditRecordResponse) valid() bool {
	if !validUUID(a.ID) ||
		!validUUID(a.Request) ||
		a.Recorded == "" ||
		!responseName.MatchString(a.Actor) ||
		a.Key == nil ||
		a.Action != "" &&
			!validAction(string(a.Action)) ||
		a.Reason != "" &&
			!validReason(string(a.Reason)) ||
		a.Resource != "" &&
			!validReason(string(a.Resource)) {
		return false
	}
	return a.validError() && a.validOrigin()
}

func (a auditRecordResponse) validError() bool {
	if len(a.Error) > 0 {
		var reason string
		if a.Outcome != failedState &&
			a.Outcome != "denied" ||
			a.Error.Kind() != '"' || json.Unmarshal(a.Error, &reason) != nil ||
			pb.ErrorReason_value["ERROR_REASON_"+reason] == 0 {
			return false
		}
	}
	return true
}

func (a auditRecordResponse) validOrigin() bool {
	if a.Protocol == "local" {
		return a.Actor == localAdmin &&
			*a.Key == "" &&
			a.Action != "" &&
			string(a.Action) == a.Operation &&
			strings.HasPrefix(a.Operation, "bootstrap.") &&
			(a.Outcome == "allowed" ||
				a.Outcome == "denied")
	}
	return a.validRemote()
}

func (a auditRecordResponse) validRemote() bool {
	return (a.Protocol == "grpc-protobuf" ||
		a.Protocol == "http-json") &&
		a.Actor != localAdmin &&
		responseName.MatchString(*a.Key) &&
		(a.Action == "" ||
			!strings.HasPrefix(string(a.Action), "bootstrap.")) &&
		len(a.Operation) <= 128 &&
		remoteOperation.MatchString(a.Operation) &&
		slices.Contains([]string{"started", "succeeded", failedState, "denied"}, a.Outcome)
}

type keyPage struct {
	Cursor *string       `json:"next_cursor"`
	Items  []keyResponse `json:"items"`
}

func (p keyPage) valid() bool {
	return p.Cursor != nil && cursorPattern.MatchString(*p.Cursor) && validItems(p.Items, maxKeys)
}

type auditPage struct {
	Cursor *string               `json:"next_cursor"`
	Items  []auditRecordResponse `json:"items"`
}

func (p auditPage) valid() bool {
	return p.Cursor != nil && cursorPattern.MatchString(*p.Cursor) && validItems(p.Items, maxItems)
}

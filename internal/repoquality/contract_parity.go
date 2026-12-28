package repoquality

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	contractPath = "api/openapi/georoute.yaml"
	protoDir     = "api/proto/georoute/v1/"
)

func contractParity(root string, files []string) []Diagnostic {
	if !slices.Contains(files, "internal/controlplane/service.go") &&
		!slices.ContainsFunc(files, func(f string) bool { return f == contractPath || strings.HasPrefix(f, protoDir) }) {
		return nil
	}
	proto, api := contractSources(root, files)
	var out []Diagnostic
	for _, msg := range compareContract(proto, api) {
		out = append(out, Diagnostic{Path: contractPath, Line: 1, Rule: "contract-parity", Message: msg})
	}
	return out
}

func contractSources(root string, files []string) (string, string) {
	var proto strings.Builder
	for _, f := range files {
		if strings.HasPrefix(f, protoDir) && strings.HasSuffix(f, ".proto") {
			b, err := os.ReadFile(filepath.Join(root, f))
			if err != nil {
				return "", ""
			}
			proto.Write(b)
			proto.WriteByte('\n')
		}
	}
	b, err := os.ReadFile(filepath.Join(root, contractPath))
	if err != nil {
		return "", ""
	}
	return proto.String(), string(b)
}

var (
	serviceBlock = regexp.MustCompile(`(?s)service\s+ControlPlaneService\s*\{([^}]*)}`)
	rpcLine      = regexp.MustCompile(`rpc\s+(\w+)\s*\(\s*(\w+)\s*\)\s*returns\s*\(\s*(stream\s+)?(\w+)\s*\)\s*;`)
	protoBlock   = regexp.MustCompile(`(?s)(message|enum)\s+(\w+)\s*\{([^}]*)}`)
	protoMember  = regexp.MustCompile(`(\w+)\s*=\s*\d+`)
	protoField   = regexp.MustCompile(`(?m)^\s*(?:(optional|repeated)\s+)?([\w.]+)\s+(\w+)\s*=\s*\d+\s*;`)
)

const schemaPrefix = "#/components/schemas/"

type apiSpec struct {
	Paths map[string]struct {
		Methods    map[string]apiMethod `yaml:",inline"`
		Parameters []apiParam
	}
	Components struct {
		Parameters    map[string]apiParam
		Schemas       map[string]apiType
		RequestBodies map[string]apiBody `yaml:"requestBodies"` //nolint:tagliatelle // OpenAPI keyword.
	}
}

type apiMethod struct {
	Body       *apiBody `yaml:"requestBody"` //nolint:tagliatelle // OpenAPI keyword.
	Responses  map[string]apiBody
	Operation  string `yaml:"operationId"` //nolint:tagliatelle // OpenAPI keyword.
	Parameters []apiParam
}

type apiBody struct {
	Content  map[string]struct{ Schema apiType }
	Ref      string `yaml:"$ref"`
	Required bool
}

type apiParam struct {
	Ref      string `yaml:"$ref"`
	Name, In string
	Schema   apiType
	Required bool
}

type apiType struct {
	Properties            map[string]apiType
	Items                 *apiType
	Ref                   string `yaml:"$ref"`
	Type, Format, Pattern string
	Enum, Required        []string
}

type messageField struct {
	label, kind, name string
}

type messages map[string][]messageField

func expectedRoutes() map[string]string {
	return map[string]string{
		"GetBreakerBaseline":     "get /v1/breaker/baselines/{country}/{target}/{instance}/{family}/{policy}",
		"GetHealth":              "get /v1/health",
		"GetStatus":              "get /v1/status",
		"GetPrincipal":           "get /v1/auth/whoami",
		"StartRun":               "post /v1/runs",
		"GetRun":                 "get /v1/runs/{run_id}",
		"ListPrefixes":           "get /v1/prefixes",
		"ListBreakerBaselines":   "get /v1/breaker/baselines",
		"ListBreakerRequests":    "get /v1/breaker/requests",
		"RequestBreakerOverride": "post /v1/breaker/overrides",
		"GetBreakerOverride":     "get /v1/breaker/overrides/{request_id}",
		"ApproveBreakerOverride": "post /v1/breaker/overrides/{request_id}/approve",
		"RejectBreakerOverride":  "post /v1/breaker/overrides/{request_id}/reject",
		"ListTargets":            "get /v1/targets",
		"GetTarget":              "get /v1/targets/{target_id}",
		"ListAuditRecords":       "get /v1/audit",
		"ListKeys":               "get /v1/keys",
		"GetKeyRequest":          "get /v1/key-requests/{request_id}",
		"ApproveKey":             "post /v1/key-requests/{request_id}/approve",
		"RevokeKey":              "post /v1/keys/{key_id}/revoke",
		"RequestKey":             "post /v1/keys",
	}
}

func (api *apiSpec) methods() map[string]apiMethod {
	ops := make(map[string]apiMethod)
	for path, item := range api.Paths {
		for method, op := range item.Methods {
			op.Parameters = slices.Concat(item.Parameters, op.Parameters)
			ops[method+" "+path] = op
		}
	}
	return ops
}

func (api *apiSpec) operations(proto string, msgs messages) []string {
	service := serviceBlock.FindStringSubmatch(proto)
	if service == nil {
		return []string{"missing ControlPlaneService"}
	}
	routes := expectedRoutes()
	ops := api.methods()
	var failures []string
	rpcs := rpcLine.FindAllStringSubmatch(service[1], -1)
	if len(ops) != len(routes) || len(rpcs) != len(routes)+1 ||
		strings.TrimSpace(rpcLine.ReplaceAllString(service[1], "")) != "" {
		return []string{"unexpected RPC or HTTP operation count or syntax"}
	}
	for _, rpc := range rpcs {
		name, req, resp := rpc[1], rpc[2], rpc[4]
		if name == "WatchEvents" && rpc[3] != "" {
			continue
		}
		route := routes[name]
		op := ops[route]
		delete(routes, name)
		if op.Operation != name || rpc[3] != "" || req != name+"Request" || resp != name+"Response" {
			failures = append(failures, name+" binding differs")
			continue
		}
		if !api.request(route, op, msgs, req) {
			failures = append(failures, req+" parameters or body differ")
		}
		if !api.response(op, msgs, resp) {
			failures = append(failures, resp+" body differs")
		}
	}
	if len(routes) != 0 {
		failures = append(failures, "missing unary operations")
	}
	return failures
}

func (api *apiSpec) parameters(route string, op apiMethod) map[string]apiParam {
	if strings.HasPrefix(route, "post ") != (op.Body != nil) {
		return nil
	}
	paths := 0
	params := make(map[string]apiParam)
	for _, p := range op.Parameters {
		if p.Ref != "" {
			p = api.Components.Parameters[strings.TrimPrefix(p.Ref, "#/components/parameters/")]
		}
		if p.In == "header" {
			continue
		}
		if _, duplicate := params[p.Name]; duplicate || p.Name == "" {
			return nil
		}
		if p.In == "path" {
			paths++
		}
		params[p.Name] = p
	}
	if paths != strings.Count(route, "{") {
		return nil
	}
	return params
}

func (api *apiSpec) request(route string, op apiMethod, msgs messages, req string) bool {
	fields, ok := msgs[req]
	if !ok {
		return false
	}
	if req == "GetBreakerBaselineRequest" {
		if !slices.Equal(fields, []messageField{{"", "BreakerKey", "key"}}) {
			return false
		}
		fields = msgs["BreakerKey"]
	}
	params := api.parameters(route, op)
	if params == nil {
		return false
	}
	var body []messageField
	for _, f := range fields {
		name := f.name
		if req == "GetTargetRequest" && name == "target" {
			name = "target_id"
		}
		path := strings.Contains(route, "{"+name+"}")
		if !path && op.Body != nil {
			body = append(body, f)
			continue
		}
		if !api.parameter(params[name], f, path, req) {
			return false
		}
		delete(params, name)
	}
	return len(params) == 0 && api.body(op.Body, req, body)
}

func (api *apiSpec) parameter(p apiParam, f messageField, path bool, req string) bool {
	location := "query"
	if path {
		location = "path"
	}
	required := path || (req == "ListPrefixesRequest" && f.name == "country")
	if p.In != location || p.Required != required || f.label != "" {
		return false
	}
	if req == "ListPrefixesRequest" && f.name == "policy" {
		return f.kind == "PolicyGroup" && p.Schema.Type == stringType &&
			slices.Equal(p.Schema.Enum, []string{"201", "202", "203"})
	}
	return api.matches(f, p.Schema)
}

func (api *apiSpec) body(b *apiBody, req string, fields []messageField) bool {
	if b == nil {
		return len(fields) == 0
	}
	body := *b
	if b.Ref != "" {
		body = api.Components.RequestBodies[strings.TrimPrefix(b.Ref, "#/components/requestBodies/")]
	}
	name := schemaAliases()[req]
	if name == "" {
		name = "ReasonRequest"
	}
	return body.Required && body.Content["application/json"].Schema.Ref == schemaPrefix+name &&
		api.object(req, name, fields)
}

func (api *apiSpec) response(op apiMethod, msgs messages, resp string) bool {
	status := "200"
	switch op.Operation {
	case "StartRun", "RequestKey", "RequestBreakerOverride":
		status = "202"
	}
	ref := op.Responses[status].Content["application/json"].Schema.Ref
	fields := msgs[resp]
	if len(fields) == 1 && fields[0].label == "" {
		name := fields[0].kind
		return ref == schemaPrefix+name && api.object(name, name, msgs[name])
	}
	name := schemaAliases()[resp]
	return ref == schemaPrefix+name && api.object(resp, name, fields)
}

// Proto3 implicit presence does not specify the required JSON members.
func optionalJSON(message, field string) bool {
	exceptions := map[string]string{
		"StartRunRequest":   "dry_run",
		"RequestKeyRequest": "auth_scheme public_key",
		"Run":               "failure_reason started_at finished_at",
		"Target":            "last_run last_commit_at",
		"CountryStatus":     "last_run last_success_at",
		"BreakerBaseline":   "recorded_at last_decision",
		"BreakerOverride":   "decided_by decision_reason decided_at",
		"AuditRecord":       "action error_reason reason resource",
		"Key":               "key_id request_id public_key requested_by approved_by expires_at revoked_at",
	}
	return slices.Contains(strings.Fields(exceptions[message]), field)
}

func (api *apiSpec) object(message, name string, fields []messageField) bool {
	s := api.Components.Schemas[name]
	if s.Type != "object" || len(fields) == 0 || len(s.Properties) != len(fields) {
		return false
	}
	required := 0
	for _, f := range fields {
		if !api.matches(f, s.Properties[f.name]) {
			return false
		}
		if f.label != "optional" && !optionalJSON(message, f.name) {
			if !slices.Contains(s.Required, f.name) {
				return false
			}
			required++
		}
	}
	return required == len(s.Required)
}

func (api *apiSpec) matches(f messageField, s apiType) bool {
	if f.label == "repeated" {
		if s.Type != "array" || s.Items == nil {
			return false
		}
		s = *s.Items
	}
	ref := s.Ref
	if ref != "" {
		if !strings.HasPrefix(ref, schemaPrefix) || s.Type != "" {
			return false
		}
		s = api.Components.Schemas[strings.TrimPrefix(ref, schemaPrefix)]
	}
	if f.kind == stringType && len(s.Enum) != 0 && ref != "" && ref != schemaPrefix+"AuditAction" {
		return false
	}
	return scalarMatches(f, s, ref)
}

const stringType = "string"

func scalarMatches(f messageField, s apiType, ref string) bool {
	switch f.kind {
	case stringType:
		return s.Type == stringType && s.Format == "" &&
			(f.name != "addr_count" || s.Pattern == "^[1-9][0-9]*$")
	case "uint32":
		return s.Type == "integer"
	case "bool":
		return s.Type == "boolean"
	case "google.protobuf.Timestamp":
		return s.Type == stringType && s.Format == "date-time"
	default:
		return ref == schemaPrefix+f.kind && s.Type != ""
	}
}

func names(re *regexp.Regexp, s string) []string {
	matches := re.FindAllStringSubmatch(s, -1)
	values := make([]string, 0, len(matches))
	for _, m := range matches {
		values = append(values, m[1])
	}
	return values
}

func enumValues(name string, fields []string) []string {
	var want []string
	prefix := ""
	for _, field := range fields {
		if strings.HasSuffix(field, "_UNSPECIFIED") {
			prefix = strings.TrimSuffix(field, "UNSPECIFIED")
			continue
		}
		v := strings.TrimPrefix(field, prefix)
		if name != "ErrorReason" {
			v = strings.ToLower(v)
		}
		if name != "ErrorReason" && name != "BreakerReason" {
			v = strings.ReplaceAll(v, "_", "-")
		}
		want = append(want, v)
	}
	return want
}

func schemaAliases() map[string]string {
	return map[string]string{
		"GetHealthResponse": "Health", "GetPrincipalResponse": "Principal", "GetStatusResponse": "StatusList",
		"ListPrefixesResponse": "PrefixPage", "ListKeysResponse": "KeyPage", "ListAuditRecordsResponse": "AuditPage",
		"ListTargetsResponse": "TargetList", "ListBreakerBaselinesResponse": "BreakerBaselineList",
		"ListBreakerRequestsResponse": "BreakerOverridePage", "RequestBreakerOverrideRequest": "BreakerOverrideRequest",
		"StartRunRequest": "StartRunRequest", "RequestKeyRequest": "KeyRequest",
	}
}

func compareContract(proto, api string) []string {
	var spec apiSpec
	if err := yaml.Unmarshal([]byte(api), &spec); err != nil {
		return []string{err.Error()}
	}
	proto = regexp.MustCompile(`//[^\n]*`).ReplaceAllString(proto, "")
	msgs := messages{}
	var failures []string
	enums := 0
	for _, m := range protoBlock.FindAllStringSubmatch(proto, -1) {
		name := m[2]
		if m[1] == "enum" {
			enums++
			s := spec.Components.Schemas[name]
			want := enumValues(name, names(protoMember, m[3]))
			slices.Sort(want)
			slices.Sort(s.Enum)
			if name != "EventType" && (s.Type != stringType || !slices.Equal(want, s.Enum)) {
				failures = append(failures, name+" enum differs")
			}
			continue
		}
		msgs[name] = nil
		for _, f := range protoField.FindAllStringSubmatch(m[3], -1) {
			msgs[name] = append(msgs[name], messageField{f[1], f[2], f[3]})
		}
		if name != "Event" && strings.TrimSpace(protoField.ReplaceAllString(m[3], "")) != "" {
			failures = append(failures, name+" unsupported field syntax")
		}
	}
	const enumCount = 14
	if enums != enumCount {
		failures = append(failures, "enum count differs")
	}
	failures = append(failures, spec.operations(proto, msgs)...)
	for name := range strings.FieldsSeq("Run Target CountryStatus Prefix Key AuditRecord BreakerKey " +
		"BreakerThresholds BreakerDecision BreakerBaseline BreakerOverride FieldViolation") {
		if !spec.object(name, name, msgs[name]) {
			failures = append(failures, name+" differs")
		}
	}
	slices.Sort(failures)
	return failures
}

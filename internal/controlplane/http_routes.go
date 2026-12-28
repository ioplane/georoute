package controlplane

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/controlplane/auth"
)

type route struct {
	method, path string
	op           auth.Operation
	query        string
}

func routes() []route {
	return []route{
		{http.MethodGet, "/v1/health", auth.OpGetHealth, ""},
		{http.MethodGet, "/v1/status", auth.OpGetStatus, "country"},
		{http.MethodGet, "/v1/auth/whoami", auth.OpGetPrincipal, ""},
		{http.MethodPost, "/v1/runs", auth.OpStartRun, ""},
		{http.MethodGet, "/v1/runs/{run_id}", auth.OpGetRun, ""},
		{http.MethodGet, "/v1/prefixes", auth.OpListPrefixes, "country family policy limit cursor"},
		{http.MethodGet, "/v1/breaker/baselines", auth.OpListBreakerBaselines, "country target"},
		{
			http.MethodGet, "/v1/breaker/baselines/{country}/{target}/{instance}/{family}/{policy}",
			auth.OpGetBreakerBaseline, "",
		},
		{http.MethodGet, "/v1/breaker/requests", auth.OpListBreakerRequests, "country state limit cursor"},
		{http.MethodPost, "/v1/breaker/overrides", auth.OpRequestBreakerOverride, ""},
		{http.MethodGet, "/v1/breaker/overrides/{request_id}", auth.OpGetBreakerOverride, ""},
		{http.MethodPost, "/v1/breaker/overrides/{request_id}/approve", auth.OpApproveBreakerOverride, ""},
		{http.MethodPost, "/v1/breaker/overrides/{request_id}/reject", auth.OpRejectBreakerOverride, ""},
		{http.MethodGet, "/v1/targets", auth.OpListTargets, ""},
		{http.MethodGet, "/v1/targets/{target_id}", auth.OpGetTarget, ""},
		{http.MethodGet, "/v1/audit", auth.OpListAuditRecords, "since until actor action limit cursor"},
		{http.MethodGet, "/v1/keys", auth.OpListKeys, "limit cursor"},
		{http.MethodGet, "/v1/key-requests/{request_id}", auth.OpGetKeyRequest, ""},
		{http.MethodPost, "/v1/key-requests/{request_id}/approve", auth.OpApproveKey, ""},
		{http.MethodPost, "/v1/keys/{key_id}/revoke", auth.OpRevokeKey, ""},
		{http.MethodPost, "/v1/keys", auth.OpRequestKey, ""},
	}
}

func matchRoute(r *http.Request) (route, []string, bool) {
	parts := strings.Split(r.URL.Path, "/")
	for _, v := range routes() {
		if v.method != r.Method {
			continue
		}
		pattern := strings.Split(v.path, "/")
		if len(pattern) != len(parts) {
			continue
		}
		var args []string
		ok := true
		for i, segment := range pattern {
			if strings.HasPrefix(segment, "{") {
				args = append(args, parts[i])
			} else if segment != parts[i] {
				ok = false
				break
			}
		}
		if ok {
			return v, args, true
		}
	}
	return route{}, nil, false
}

func (v route) decode(raw string, args []string, body []byte) (Input, error) {
	in, err := v.parseQueryParams(raw)
	if err != nil {
		return in, err
	}
	if len(args) > 0 {
		if err = in.path(v.op, args); err != nil {
			return in, err
		}
	}
	if v.method == http.MethodPost {
		err = in.decodeBody(v.op, body)
	}
	return in, err
}

func (in *Input) path(op auth.Operation, args []string) error {
	in.ID = args[0]
	switch op {
	case auth.OpGetBreakerBaseline:
		const keyParts = 5
		if len(args) != keyParts {
			return invalid("key", auth.ViolationInvalidFormat)
		}
		in.Baseline = BreakerKey{args[0], TargetKind(args[1]), args[2], args[3], args[4]}
		return validateBreakerKey(in.Baseline)
	case auth.OpGetTarget:
		in.Target = TargetKind(in.ID)
		if !validTarget(in.Target) {
			return fieldError("target_id", in.ID, auth.ViolationInvalidValue)
		}
	case auth.OpRevokeKey:
		if !namePattern.MatchString(in.ID) {
			return fieldError("key_id", in.ID, auth.ViolationInvalidFormat)
		}
		if in.ID == auth.ReservedKeyID {
			return invalid("key_id", auth.ViolationInvalidValue)
		}
	default:
		if !uuidPattern.MatchString(in.ID) {
			field := "request_id"
			if op == auth.OpGetRun {
				field = "run_id"
			}
			return fieldError(field, in.ID, auth.ViolationInvalidFormat)
		}
	}
	return nil
}

func (v route) emptyQuery(k string) error {
	if k == "country" && v.op == auth.OpListPrefixes {
		return invalid(k, auth.ViolationRequired)
	}
	return invalid(k, auth.ViolationInvalidFormat)
}

func (v route) parseQueryParams(raw string) (Input, error) {
	q, err := url.ParseQuery(raw)
	if err != nil {
		return Input{}, invalid("query", auth.ViolationInvalidFormat)
	}
	for k, values := range q {
		if !slices.Contains(strings.Fields(v.query), k) {
			return Input{}, invalid("query", auth.ViolationUnknown)
		}
		if len(values) != 1 {
			return Input{}, invalid(k, auth.ViolationDuplicate)
		}
		if values[0] == "" {
			return Input{}, v.emptyQuery(k)
		}
	}
	in := Input{
		Country: q.Get("country"), State: q.Get("state"), Target: TargetKind(q.Get("target")),
		Cursor: q.Get("cursor"), Limit: auth.DefaultAuditLimit,
	}
	if q.Has("limit") {
		n, e := strconv.ParseUint(q.Get("limit"), 10, 16)
		maximum := auth.MaxAuditLimit
		if v.op == auth.OpListKeys || v.op == auth.OpListBreakerRequests {
			maximum = auth.MaxKeysLimit
		}
		if e != nil || n < 1 || n > uint64(maximum) {
			return in, invalid("limit", auth.ViolationOutOfRange)
		}
		in.Limit = int(n)
	}
	in.Prefixes = PrefixQuery{in.Country, q.Get("family"), q.Get("policy"), in.Cursor, in.Limit}
	if err = in.filters(v.op); err != nil {
		return in, err
	}
	if v.op == auth.OpListAuditRecords {
		err = in.auditFilters(q)
	}
	return in, err
}

func (in *Input) filters(op auth.Operation) error {
	switch {
	case (in.Country != "" || op == auth.OpListPrefixes) && !validCountry(in.Country):
		return countryError("country", in.Country)
	case in.Target != "" && !validTarget(in.Target):
		return invalid("target", auth.ViolationInvalidValue)
	case in.State != "" && !validState(in.State):
		return invalid("state", auth.ViolationInvalidValue)
	case in.Prefixes.Family != "" && !validFamily(in.Prefixes.Family):
		return invalid("family", auth.ViolationInvalidValue)
	case in.Prefixes.Policy != "" && !validPolicy(in.Prefixes.Policy):
		return invalid("policy", auth.ViolationInvalidValue)
	case len(in.Cursor) > auth.MaxCursorBytes || !cursorPattern.MatchString(in.Cursor):
		return problem(auth.ReasonCursorInvalid)
	}
	return nil
}

var actionPattern = regexp.MustCompile(`^(run|breaker (request|approve|reject)-override|` +
	`keys (request-add|approve-add|revoke)|bootstrap\.(import|recover)_keys)$`)

func (in *Input) auditFilters(q url.Values) error {
	a := auth.AuditQuery{Limit: in.Limit, Cursor: in.Cursor, Actor: q.Get("actor"), Action: q.Get("action")}
	if a.Actor != "" && !namePattern.MatchString(a.Actor) {
		return invalid("actor", auth.ViolationInvalidFormat)
	}
	if a.Action != "" && !actionPattern.MatchString(a.Action) {
		return invalid("action", auth.ViolationInvalidValue)
	}
	for k, dst := range map[string]*time.Time{"since": &a.Since, "until": &a.Until} {
		if q.Has(k) {
			t, err := time.Parse(time.RFC3339, q.Get(k))
			if err != nil || t.UTC().Format(time.RFC3339) != q.Get(k) {
				return invalid(k, auth.ViolationInvalidFormat)
			}
			*dst = t
		}
	}
	if !a.Until.IsZero() && !a.Since.Before(a.Until) {
		return invalid("until", auth.ViolationOutOfRange)
	}
	in.Audit = a
	return nil
}

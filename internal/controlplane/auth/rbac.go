package auth

// Policy describes the roles and audit action for a registered operation.
type Policy struct {
	Role      Role
	Alternate Role
	Action    string
	SoD       bool
}

// Mutation reports whether a request needs an idempotency key.
func (p Policy) Mutation() bool {
	return p.Action != ""
}

// PolicyFor returns a copy of the policy. An empty role permits every defined role.
func PolicyFor(op Operation) (Policy, bool) {
	switch op {
	case OpGetHealth, OpGetStatus, OpGetPrincipal, OpListPrefixes, OpListBreakerBaselines,
		OpGetBreakerBaseline, OpListTargets, OpGetTarget, OpWatchEvents:
		return Policy{}, true
	case OpStartRun:
		return Policy{Role: RoleOperator, Action: "run"}, true
	case OpGetRun:
		return Policy{Role: RoleOperator}, true
	case OpListBreakerRequests, OpGetBreakerOverride:
		return Policy{Role: RoleOperator, Alternate: RoleApprover}, true
	case OpRequestBreakerOverride:
		return Policy{Role: RoleOperator, Action: "breaker request-override"}, true
	case OpApproveBreakerOverride:
		return Policy{Role: RoleApprover, Action: "breaker approve-override", SoD: true}, true
	case OpRejectBreakerOverride:
		return Policy{Role: RoleApprover, Action: "breaker reject-override"}, true
	case OpListAuditRecords:
		return Policy{Role: RoleAuditor}, true
	case OpListKeys, OpGetKeyRequest:
		return Policy{Role: RoleAuditor, Alternate: RoleKeyAdmin}, true
	case OpRequestKey:
		return Policy{Role: RoleKeyAdmin, Action: "keys request-add"}, true
	case OpApproveKey:
		return Policy{Role: RoleKeyAdmin, Action: "keys approve-add", SoD: true}, true
	case OpRevokeKey:
		return Policy{Role: RoleKeyAdmin, Action: "keys revoke"}, true
	default:
		return Policy{}, false
	}
}

// Authorize checks role membership and separation of duties at principal scope.
func Authorize(actor Principal, op Operation, requesterPrincipal string) error {
	return authorize(actor, op, requesterPrincipal, false)
}

func authorize(actor Principal, op Operation, requesterPrincipal string, roleOnly bool) error {
	p, ok := PolicyFor(op)
	if !ok || !validPrincipal(actor.ID) || !actor.Role.Valid() ||
		(actor.AuthScheme == AuthSchemeHKDFHMACSHA256 && actor.Role.IsAutomationForbidden()) ||
		(p.Role != "" && actor.Role != p.Role && actor.Role != p.Alternate) {
		return failure(ReasonPermissionDenied)
	}
	if !roleOnly && p.SoD && (requesterPrincipal == "" || actor.ID == requesterPrincipal) {
		return failure(ReasonSoDSamePrincipal)
	}

	return nil
}

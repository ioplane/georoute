package controlplane

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"unicode/utf8"

	"github.com/ioplane/georoute/internal/controlplane/auth"
)

func invalid(field string, code auth.ViolationCode) error {
	e := problem(auth.ReasonInvalidArgument)
	e.Violations = []auth.FieldViolation{{Field: field, Code: code, Message: "invalid request field"}}
	return e
}

func fieldError(field, value string, code auth.ViolationCode) error {
	if value == "" {
		code = auth.ViolationRequired
	}
	return invalid(field, code)
}

func countryError(field, value string) error {
	if !countryPattern.MatchString(value) {
		return fieldError(field, value, auth.ViolationInvalidFormat)
	}
	return invalid(field, auth.ViolationInvalidValue)
}

func strictJSONDecode(data []byte, dst any) error {
	const field = "body"
	err := json.Unmarshal(data, dst, json.RejectUnknownMembers(true))
	switch {
	case errors.Is(err, jsontext.ErrDuplicateName):
		return invalid(field, auth.ViolationDuplicate)
	case errors.Is(err, json.ErrUnknownName):
		return invalid(field, auth.ViolationUnknown)
	case err != nil || !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")):
		return invalid(field, auth.ViolationInvalidFormat)
	}
	dec := jsontext.NewDecoder(bytes.NewReader(data))
	for dec.PeekKind() != 0 {
		tok, e := dec.ReadToken()
		if e != nil || tok.Kind() == 'n' {
			return invalid(field, auth.ViolationInvalidFormat)
		}
	}
	return nil
}

func (in *Input) decodeBody(op auth.Operation, b []byte) error {
	switch op {
	case auth.OpStartRun:
		if err := strictJSONDecode(b, &in.Run); err != nil {
			return err
		}
		if !validCountry(in.Run.Country) {
			return countryError("country", in.Run.Country)
		}
		if !validTarget(in.Run.Target) {
			return fieldError("target", string(in.Run.Target), auth.ViolationInvalidValue)
		}
		in.Reason = in.Run.Reason
	case auth.OpRequestBreakerOverride:
		if err := strictJSONDecode(b, &in.Override); err != nil {
			return err
		}
		if err := validateBreakerKey(in.Override.Key); err != nil {
			return err
		}
		if !digestPattern.MatchString(in.Override.CandidateSHA256) {
			return fieldError("candidate_sha256", in.Override.CandidateSHA256, auth.ViolationInvalidFormat)
		}
		in.Reason = in.Override.Reason
	case auth.OpRequestKey:
		if err := in.decodeKey(b); err != nil {
			return err
		}
	default:
		var req struct {
			Reason string `json:"reason"`
		}
		if err := strictJSONDecode(b, &req); err != nil {
			return err
		}
		in.Reason = req.Reason
	}
	return validateReason(in.Reason)
}

func validateReason(reason string) error {
	if utf8.RuneCountInString(reason) > maxReason {
		return invalid("reason", auth.ViolationTooLong)
	}
	if !validReason(reason) {
		return fieldError("reason", reason, auth.ViolationInvalidFormat)
	}
	return nil
}

func (in *Input) decodeKey(b []byte) error {
	k := &in.Key
	k.AuthScheme = auth.AuthSchemeEd25519
	if err := strictJSONDecode(b, k); err != nil {
		return err
	}
	present := false
	if k.AuthScheme == auth.AuthSchemeHKDFHMACSHA256 {
		var fields map[string]jsontext.Value
		if err := json.Unmarshal(b, &fields); err != nil {
			return invalid("body", auth.ViolationInvalidFormat)
		}
		present = fields["public_key"] != nil
	}
	return in.validateKey(present)
}

func (in *Input) validateKey(present bool) error {
	k := &in.Key
	in.Reason = k.Reason
	if !namePattern.MatchString(k.Subject) {
		return fieldError("subject", k.Subject, auth.ViolationInvalidFormat)
	}
	if k.Subject == auth.ReservedLocalActor {
		return invalid("subject", auth.ViolationInvalidValue)
	}
	if !k.Role.Valid() {
		return fieldError("role", string(k.Role), auth.ViolationInvalidValue)
	}
	switch k.AuthScheme {
	case auth.AuthSchemeEd25519:
		if len(k.PublicKey) > auth.MaxPublicKeyBytes {
			return invalid("public_key", auth.ViolationTooLong)
		}
		if _, err := auth.ParseEd25519PublicKey(k.PublicKey); err != nil {
			return fieldError("public_key", k.PublicKey, auth.ViolationInvalidFormat)
		}
	case auth.AuthSchemeHKDFHMACSHA256:
		if present {
			return invalid("public_key", auth.ViolationForbidden)
		}
		if k.Role.IsAutomationForbidden() {
			return invalid("role", auth.ViolationForbidden)
		}
	default:
		return invalid("auth_scheme", auth.ViolationInvalidValue)
	}
	return nil
}

package telemetry

import (
	"log/slog"
	"regexp"
	"strings"
)

const redacted = "[REDACTED]"

var (
	secretName = regexp.MustCompile(`(?i)(^|[^a-z0-9])(?:token|secret|password|passwd|pwd|passphrase|` +
		`authorization|api[._ -]?key|(?:access|private|signing|master|manifest)[._ -]key|` +
		`hmac|cookie|credentials?)(?:$|[^a-z0-9])`)
	privatePEM = regexp.MustCompile(`(?s)-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY-----.*?` +
		`(?:-----END ([A-Z0-9]+ )*PRIVATE KEY-----|$)`)

	authorization = regexp.MustCompile(`(?i)\b(Bearer|Basic)[ \t]+[a-z0-9._~+/-]+=*`)
	userinfo      = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@\s?#]*:[^/@\s?#]*@`)
	querySecret   = regexp.MustCompile(
		`(?i)((?:^|[?&\s])(?:token|api_key|apikey|key|access_token|secret|password|auth)=)` +
			`[^&#\s]*`)
)

func secretKey(key string) bool {
	name := strings.ToLower(key)
	if strings.HasSuffix(name, "_file") || strings.HasSuffix(name, "_path") {
		return false
	}

	return secretName.MatchString(name)
}

func redactString(s string) string {
	if strings.Contains(s, "-----BEGIN ") {
		s = privatePEM.ReplaceAllString(s, redacted)
	}
	if strings.Contains(s, "://") {
		s = userinfo.ReplaceAllString(s, "${1}"+redacted+"@")
	}
	if strings.ContainsAny(s, " \t") {
		s = authorization.ReplaceAllString(s, "${1} "+redacted)
	}
	if strings.Contains(s, "=") {
		s = querySecret.ReplaceAllString(s, "${1}"+redacted)
	}

	return s
}

func redactAttr(a slog.Attr, secret bool) slog.Attr {
	if secret || secretKey(a.Key) {
		return slog.String(a.Key, redacted)
	}
	value := a.Value.Resolve()
	switch value.Kind() {
	case slog.KindGroup:
		group := value.Group()
		clean := make([]slog.Attr, len(group))
		for i, member := range group {
			clean[i] = redactAttr(member, false)
		}

		return slog.GroupAttrs(a.Key, clean...)
	case slog.KindString:
		return slog.String(a.Key, redactString(value.String()))
	case slog.KindAny:
		if err, ok := value.Any().(error); ok {
			return slog.String(a.Key, redactString(err.Error()))
		}
	default:
	}

	return slog.Attr{Key: a.Key, Value: value}
}

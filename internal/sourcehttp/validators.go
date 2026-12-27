package sourcehttp

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// TLSConfig sets the protocol floor without disabling certificate verification.
func TLSConfig(allowTLS12 bool) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if allowTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}

	return cfg
}

const (
	etagHeader     = "ETag"
	modifiedHeader = "Last-Modified"
	matchHeader    = "If-None-Match"
	sinceHeader    = "If-Modified-Since"
)

// Validators belong to one verified representation of one request.
type Validators struct {
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
}

// ErrValidators rejects ambiguous or unsafe conditional headers.
var ErrValidators = errors.New("invalid HTTP cache validators")

// Matches checks the final request and the representation identified by a 304.
func (v *Validators) Matches(resp *http.Response) bool {
	if *v == (Validators{}) || resp.Request == nil {
		return false
	}
	h := resp.Request.Header
	if !matchesHeader(h, matchHeader, v.ETag) || !matchesHeader(h, sinceHeader, v.LastModified) {
		return false
	}
	if !matchesHeader(resp.Header, etagHeader, v.ETag) {
		return false
	}

	return v.ETag != "" || matchesHeader(resp.Header, modifiedHeader, v.LastModified)
}

func matchesHeader(h http.Header, key, want string) bool {
	values := h.Values(key)
	if want == "" {
		return len(values) == 0
	}

	return len(values) == 1 && values[0] == want
}

// UpdateForRequest validates mirror headers but never binds them to the original URL.
func (v *Validators) UpdateForRequest(resp *http.Response, original *url.URL) error {
	if err := v.Update(resp.Header); err != nil {
		return err
	}
	if resp.StatusCode == http.StatusOK &&
		(resp.Request == nil || resp.Request.URL == nil || resp.Request.URL.String() != original.String()) {
		*v = Validators{}
	}
	if v.ETag == "" {
		return nil
	}
	if user := original.User; user != nil {
		v.DropReflectedETag(user.Username())
		if password, ok := user.Password(); ok {
			v.DropReflectedETag(password)
		}
		if resp.Request != nil {
			v.DropReflectedETag(strings.TrimPrefix(resp.Request.Header.Get("Authorization"), "Basic "))
		}
	}
	for _, values := range original.Query() {
		for _, value := range values {
			v.DropReflectedETag(value)
		}
	}

	return nil
}

// DropReflectedETag clears both validators so a date-only refresh cannot echo the discarded tag on 304.
func (v *Validators) DropReflectedETag(secret string) {
	if secret == "" || v.ETag == "" {
		return
	}
	query, queryErr := url.QueryUnescape(v.ETag)
	path, pathErr := url.PathUnescape(v.ETag)
	// Reject nested escapes, including %2B that would become a space on the next query decode.
	if queryErr != nil || pathErr != nil || strings.ContainsAny(query, "%+") || strings.Contains(v.ETag, secret) ||
		strings.Contains(query, secret) || strings.Contains(path, secret) {
		*v = Validators{}
	}
}

// Update retains absent fields on 304. Start with empty validators on 200.
func (v *Validators) Update(h http.Header) error {
	if len(h.Values(etagHeader)) > 1 || len(h.Values(modifiedHeader)) > 1 {
		return ErrValidators
	}
	if tags := h.Values(etagHeader); len(tags) == 1 {
		if tags[0] == "" {
			return ErrValidators
		}
		v.ETag = tags[0]
	}
	if dates := h.Values(modifiedHeader); len(dates) == 1 {
		if dates[0] == "" {
			return ErrValidators
		}
		v.LastModified = dates[0]
	}

	return v.Validate()
}

// Validate checks both remote headers and values restored from disk.
func (v *Validators) Validate() error {
	const maxTag, maxDate = 1024, 64
	if len(v.ETag) > maxTag || len(v.LastModified) > maxDate {
		return ErrValidators
	}
	if v.LastModified != "" {
		if _, err := http.ParseTime(v.LastModified); err != nil {
			return ErrValidators
		}
	}
	if v.ETag == "" {
		return nil
	}
	tag := strings.TrimPrefix(v.ETag, "W/")
	const quotes = 2
	if len(tag) < quotes || tag[0] != '"' || tag[len(tag)-1] != '"' {
		return ErrValidators
	}
	for _, ch := range tag[1 : len(tag)-1] {
		if ch <= ' ' || ch == '"' || ch > '~' {
			return ErrValidators
		}
	}

	return nil
}

// StripValidators prevents redirects from revalidating a different resource.
func StripValidators(h http.Header) {
	h.Del(matchHeader)
	h.Del(sinceHeader)
}

// Apply attaches only validators from the selected cache generation.
func (v *Validators) Apply(h http.Header) {
	StripValidators(h)
	if v.ETag != "" {
		h.Set(matchHeader, v.ETag)
	}
	if v.LastModified != "" {
		h.Set(sinceHeader, v.LastModified)
	}
}

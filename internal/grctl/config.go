// Package grctl implements the operator command tree.
package grctl

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"
	"github.com/spf13/cobra"

	"github.com/ioplane/georoute/internal/controlplane/client"
	"github.com/ioplane/georoute/internal/fsio"
)

const (
	contextName  = "context"
	fileLimit    = 64 << 10
	caLimit      = 256 << 10
	keyLimit     = 65
	operator     = "operator"
	automation   = "automation"
	output       = "output"
	country      = "country"
	endpoint     = "endpoint"
	timeout      = "timeout"
	fingerprint  = "identity_fingerprint"
	hmacFile     = "hmac_key_file"
	identityFile = "identity_file"
	certFile     = "client_cert_file"
	clientKey    = "client_key_file"
	caFile       = "ca_file"
	keyID        = "key_id"
	principal    = "principal"
	audience     = "audience"
	auth         = "auth"
	tableMode    = "table"
	jsonMode     = "json"
	yamlMode     = "yaml"
)

var (
	namePattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	countryPattern  = regexp.MustCompile(`^[A-Z]{2}$`)
	audiencePattern = regexp.MustCompile(`^[ -~]{1,253}$`)
)

type (
	settings map[string]string
	config   struct {
		Defaults settings            `toml:"defaults,omitempty"`
		Contexts map[string]settings `toml:"contexts,omitempty"`
		Active   *string             `toml:"active_context,omitempty"`
		Version  int                 `toml:"version"`
	}
)

func keys() []string {
	return []string{
		country, output, timeout, endpoint, audience, caFile, certFile, clientKey, auth, principal, keyID,
		fingerprint, identityFile, hmacFile,
	}
}
func invalid(field string) error { return fmt.Errorf("%w: %s", client.ErrInput, field) }
func flagName(k string) string   { return strings.ReplaceAll(k, "_", "-") }
func lookup(cmd *cobra.Command, k string) (string, bool) {
	if f := cmd.Flags().Lookup(flagName(k)); f != nil && f.Changed {
		return f.Value.String(), true
	}
	v := os.Getenv("GRCTL_" + strings.ToUpper(k))
	return v, v != ""
}

func readConfig(cmd *cobra.Command) (config, string, error) {
	cfg := config{Contexts: make(map[string]settings)}
	path, explicit := lookup(cmd, "config")
	if !explicit {
		base := os.Getenv("XDG_CONFIG_HOME")
		if base == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return cfg, "", invalid("home")
			}
			base = filepath.Join(home, ".config")
		}
		path = filepath.Join(base, "grctl", "config.toml")
	}
	raw, err := fsio.ReadRegularBounded(path, fileLimit, true)
	if errors.Is(err, os.ErrNotExist) && !explicit {
		cfg.Version = 1
		return cfg, path, nil
	}
	if err != nil {
		return cfg, "", invalid("config")
	}
	defer clear(raw)
	if toml.NewDecoder(bytes.NewReader(raw)).DisallowUnknownFields().Decode(&cfg) != nil {
		return cfg, "", invalid("config")
	}
	return cfg, path, cfg.validate()
}

func (cfg *config) validate() error {
	if cfg.Version != 1 || cfg.Active != nil && (*cfg.Active == "" || cfg.Contexts[*cfg.Active] == nil) {
		return invalid("config")
	}
	for k := range cfg.Defaults {
		if k != output && k != timeout && k != country {
			return invalid("defaults")
		}
	}
	if err := cfg.Defaults.validate(true); err != nil {
		return err
	}
	for name, v := range cfg.Contexts {
		if !namePattern.MatchString(name) {
			return invalid("context name")
		}
		if err := v.validate(true); err != nil {
			return err
		}
	}
	return nil
}

func validValue(k, v string, file bool) bool {
	if v == "" {
		return false
	}
	switch k {
	case country:
		return countryPattern.MatchString(v)
	case output:
		return slices.Contains([]string{tableMode, jsonMode, yamlMode}, v)
	case timeout:
		return validDuration(v)
	case endpoint:
		return client.ValidateEndpoint(v) == nil
	case audience:
		return audiencePattern.MatchString(v)
	case principal, keyID:
		return namePattern.MatchString(v)
	case auth:
		return v == operator || v == automation
	case fingerprint:
		return validFingerprint(v)
	case caFile, certFile, clientKey, identityFile, hmacFile:
		return !file || filepath.IsAbs(v)
	default:
		return false
	}
}

func validDuration(v string) bool {
	d, err := time.ParseDuration(v)
	return err == nil && d >= time.Second && d <= time.Hour
}

func validFingerprint(v string) bool {
	raw, ok := strings.CutPrefix(v, "SHA256:")
	b, err := base64.RawStdEncoding.Strict().DecodeString(raw)
	return ok && err == nil && len(b) == 32 && base64.RawStdEncoding.EncodeToString(b) == raw
}

func (v settings) validate(file bool) error {
	for k, s := range v {
		if !validValue(k, s, file) {
			return invalid(k)
		}
	}
	if (v[certFile] == "") != (v[clientKey] == "") {
		return invalid("mTLS pair")
	}
	if v[auth] == automation {
		if v[hmacFile] == "" || v[identityFile] != "" || v[fingerprint] != "" {
			return invalid(auth)
		}
	} else if v[hmacFile] != "" {
		return invalid(auth)
	}
	return nil
}

func (cfg *config) activeName() string {
	if cfg.Active == nil {
		return ""
	}
	return *cfg.Active
}

func (cfg *config) resolve(cmd *cobra.Command) (settings, error) {
	if cmd.CommandPath() == "grctl context set" {
		v := settings{timeout: "30s", output: tableMode}
		maps.Copy(v, cfg.Defaults)
		for _, k := range []string{output, timeout} {
			if cmd.Flags().Changed(k) {
				v[k] = flag(cmd, k)
			}
		}
		return v, v.validate(false)
	}
	name, ok := lookup(cmd, contextName)
	if !ok {
		name = cfg.activeName()
	}
	if (ok || name != "") && cfg.Contexts[name] == nil {
		return nil, invalid(contextName)
	}
	v := settings{output: tableMode, timeout: "30s", auth: operator}
	maps.Copy(v, cfg.Defaults)
	maps.Copy(v, cfg.Contexts[name])
	for _, k := range keys() {
		if s, set := lookup(cmd, k); set {
			v[k] = s
		}
	}
	return v, v.validate(false)
}

func (cfg *config) manage(cmd *cobra.Command, args []string, path string) (any, error) {
	name := cfg.activeName()
	if len(args) > 0 {
		name = args[0]
	}
	if cmd.Name() == "list" {
		return map[string]any{"active_context": cfg.activeName(), "contexts": slices.Sorted(maps.Keys(cfg.Contexts))}, nil
	}
	if !namePattern.MatchString(name) {
		return nil, invalid("context name")
	}
	v := cfg.Contexts[name]
	if cmd.Name() != "set" && v == nil {
		return nil, &client.CommandError{Code: client.Conflict, Message: "context not found", Reason: "NOT_FOUND"}
	}
	switch cmd.Name() {
	case "show":
		return v, nil
	case "use":
		cfg.Active = &name
	case "delete":
		if name == cfg.activeName() {
			return nil, &client.CommandError{
				Code: client.Conflict, Message: "cannot delete active context",
				Reason: "ACTIVE_CONTEXT",
			}
		}
		delete(cfg.Contexts, name)
	case "set":
		cfg.update(cmd, name)
	}
	return cfg.save(path, name)
}

func (cfg *config) update(cmd *cobra.Command, name string) {
	if cfg.Contexts[name] == nil {
		cfg.Contexts[name] = settings{}
	}
	for _, k := range keys() {
		if f := cmd.Flags().Lookup(flagName(k)); f != nil && f.Changed {
			cfg.Contexts[name][k] = f.Value.String()
		}
	}
}

func (cfg *config) save(path, name string) (any, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	raw, err := toml.Marshal(cfg)
	if err != nil || len(raw) > fileLimit {
		return nil, invalid("config")
	}
	if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create config directory: %w", err)
	}
	if err = fsio.AtomicWriteMode(path, raw, fsio.SecretFileMode); err != nil {
		return nil, fmt.Errorf("write config: %w", err)
	}
	return map[string]string{contextName: name}, nil
}

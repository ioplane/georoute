// Package app composes CLI flag parsing, GEOROUTE_* environment binding,
// offline signed-manifest and CIDR-diff commands, source pipelines (RIPE Stat,
// IP intelligence, and multi-source provenance), and target dispatch (FRR,
// GoBGP feed, ocserv profile, Cisco IOS XE, and plain CIDR file).
package app

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
)

// ErrInvalidEnv reports a malformed GEOROUTE_* environment variable value.
var ErrInvalidEnv = errors.New("invalid GEOROUTE_* environment variable")

// ApplyEnv populates any CLI flag not explicitly passed on the command line
// from its matching GEOROUTE_<FLAG_NAME> environment variable. Empty values are
// ignored except for UDS mode, breaker and IOS XE timer, family, IPv6 and exclusion settings.
func ApplyEnv(fs *flag.FlagSet) error {
	return ApplyEnvLookup(fs, os.LookupEnv)
}

// ApplyEnvLookup applies GEOROUTE_* environment variables using a custom lookup function.
func ApplyEnvLookup(fs *flag.FlagSet, lookup func(string) (string, bool)) error {
	visited := make(map[string]bool)
	fs.Visit(func(fl *flag.Flag) {
		visited[fl.Name] = true
	})

	var applyErr error
	// Include control plane flags without a separate environment allowlist.
	fs.VisitAll(func(fl *flag.Flag) {
		if applyErr != nil || visited[fl.Name] || fl.Name == "version" {
			return
		}
		envName := FlagEnvName(fl.Name)
		raw, ok := lookup(envName)
		if !ok {
			return
		}
		raw, ok = envFlagValue(fl.Name, raw)
		if !ok {
			return
		}
		// Record explicit environment settings, including false, for source validation.
		if setErr := fs.Set(fl.Name, raw); setErr != nil {
			applyErr = fmt.Errorf("%w: %s: %w", ErrInvalidEnv, envName, setErr)
		}
		visited[fl.Name] = true
	})

	if applyErr != nil {
		return applyErr
	}
	if visited["cache-max-age"] && (visited["cache-refresh-ttl"] || visited["cache-max-stale-age"]) {
		return fmt.Errorf("%w: --cache-max-age conflicts with --cache-refresh-ttl or --cache-max-stale-age",
			ErrInvalidStartup)
	}

	return nil
}

func envFlagValue(name, raw string) (string, bool) {
	if strings.HasPrefix(name, "otlp-") {
		return raw, raw != ""
	}
	if strings.HasPrefix(name, "circuit-breaker") || strictIOSXEOption(name) ||
		name == "iosxe-revert-timer" || name == "control-plane-uds-mode" {
		return raw, true
	}
	if !strings.HasPrefix(name, "ocserv-") && name != "control-plane-uds-path" {
		raw = strings.TrimSpace(raw)
	}
	return raw, raw != ""
}

// FlagEnvName converts a kebab-case flag name into its GEOROUTE_<UPPER_SNAKE> variable name.
func FlagEnvName(flagName string) string {
	return "GEOROUTE_" + strings.ToUpper(strings.ReplaceAll(flagName, "-", "_"))
}

package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
)

var errInvalidEnv = errors.New("invalid GEOROUTE_* environment variable")

// applyEnv populates any CLI flag that was not explicitly set on the command
// line from its matching GEOROUTE_<FLAG_NAME> environment variable. Empty
// environment values are ignored so systemd EnvironmentFile templates with
// unset or blank optional variables never clobber defaults or fail flag.Parse.
func applyEnv(fs *flag.FlagSet) error {
	return applyEnvLookup(fs, os.LookupEnv)
}

func applyEnvLookup(fs *flag.FlagSet, lookup func(string) (string, bool)) error {
	visited := make(map[string]bool)
	fs.Visit(func(fl *flag.Flag) {
		visited[fl.Name] = true
	})

	var applyErr error
	fs.VisitAll(func(fl *flag.Flag) {
		if applyErr != nil || visited[fl.Name] || fl.Name == "version" {
			return
		}
		envName := flagEnvName(fl.Name)
		raw, ok := lookup(envName)
		if !ok {
			return
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		setErr := fl.Value.Set(trimmed)
		if setErr != nil {
			applyErr = fmt.Errorf("%w: %s=%q: %w", errInvalidEnv, envName, trimmed, setErr)
		}
	})

	return applyErr
}

func flagEnvName(flagName string) string {
	return "GEOROUTE_" + strings.ToUpper(strings.ReplaceAll(flagName, "-", "_"))
}

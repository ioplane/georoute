package repoquality

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

var errDependency = errors.New("invalid binary dependency graph")

func checkDependencies(ctx context.Context, root string) error {
	for _, arch := range []string{"amd64", "arm64"} {
		for _, binary := range []string{pkgCmdGeoroute, pkgCmdGrctl} {
			for _, osName := range []string{"linux", "darwin", "freebsd", "openbsd", "windows"} {
				if binary == pkgCmdGeoroute && osName == "windows" {
					continue
				}
				//nolint:gosec // G204: binary is one of two constant package paths.
				cmd := exec.CommandContext(ctx, "go", "list", "-deps", "./"+binary)
				cmd.Dir = root
				cmd.Env = append(cmd.Environ(), "CGO_ENABLED=0", "GOOS="+osName, "GOARCH="+arch)
				out, err := cmd.Output()
				if err != nil {
					return fmt.Errorf("list %s %s/%s dependencies: %w", binary, osName, arch, err)
				}
				if err = validateDependencies(binary, strings.Fields(string(out))); err != nil {
					return fmt.Errorf("%s/%s: %w", osName, arch, err)
				}
			}
		}
	}
	return nil
}

func validateDependencies(binary string, deps []string) error {
	forbidden := []string{
		"github.com/spf13/cobra", "github.com/spf13/pflag", "github.com/pelletier/go-toml/v2",
		"go.yaml.in/yaml", "golang.org/x/term", moduleImportPrefix + pkgGrctl, moduleImportPrefix + pkgControlPlaneClient,
	}
	if binary == pkgCmdGrctl {
		packages := []string{
			pkgApp, pkgFRR, pkgIOSXE, pkgGoBGP, pkgOcserv, pkgProviders, pkgProvenance, pkgTelemetry,
			pkgControlPlane, pkgControlPlaneAuth,
		}
		forbidden = make([]string, 0, len(packages)+3)
		forbidden = append(forbidden, "go.opentelemetry.io")
		for _, pkg := range packages {
			forbidden = append(forbidden, moduleImportPrefix+pkg)
		}
	}
	forbidden = append(forbidden, "gopkg.in/yaml.v3", "github.com/zalando/go-keyring")
	found := false
	for _, dep := range deps {
		if dep == moduleImportPrefix+binary {
			found = true
		}
		if binary == pkgCmdGrctl && dep == moduleImportPrefix+pkgControlPlaneClient {
			continue
		}
		for _, prefix := range forbidden {
			if dep == prefix || strings.HasPrefix(dep, prefix+"/") {
				return fmt.Errorf("%w: %s imports %s", errDependency, binary, dep)
			}
		}
	}
	if !found {
		return fmt.Errorf("%w: missing %s", errDependency, binary)
	}
	return nil
}

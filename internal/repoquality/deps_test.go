package repoquality

import "testing"

func TestBinaryIsolation(t *testing.T) {
	if err := checkDependencies(t.Context(), "../.."); err != nil {
		t.Fatal(err)
	}
	for binary, forbidden := range map[string][]string{
		pkgCmdGeoroute: {
			"github.com/spf13/cobra", "github.com/spf13/pflag", "github.com/pelletier/go-toml/v2",
			"go.yaml.in/yaml/v3", "go.yaml.in/yaml/v4", "golang.org/x/term", moduleImportPrefix + pkgGrctl, moduleImportPrefix + pkgControlPlaneClient,
		},
		pkgCmdGrctl: {
			"go.opentelemetry.io/auto/sdk", "go.opentelemetry.io/otel", "go.opentelemetry.io/otel/trace", "go.opentelemetry.io/proto/otlp",
			moduleImportPrefix + pkgApp, moduleImportPrefix + pkgFRR, moduleImportPrefix + pkgIOSXE, moduleImportPrefix + pkgGoBGP,
			moduleImportPrefix + pkgOcserv, moduleImportPrefix + pkgProviders, moduleImportPrefix + pkgProvenance,
			moduleImportPrefix + pkgTelemetry, moduleImportPrefix + pkgControlPlane, moduleImportPrefix + pkgControlPlaneAuth,
		},
	} {
		if validateDependencies(binary, nil) == nil {
			t.Fatal("empty graph")
		}
		for _, dep := range append(forbidden, "gopkg.in/yaml.v3", "github.com/zalando/go-keyring") {
			if validateDependencies(binary, []string{moduleImportPrefix + binary, dep}) == nil {
				t.Errorf("%s accepted %s", binary, dep)
			}
		}
	}
	if err := checkDependencies(t.Context(), t.TempDir()); err == nil {
		t.Fatal("missing module")
	}
}

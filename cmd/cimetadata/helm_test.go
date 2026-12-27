package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	chartName   = "georoute-2.3.0.tgz"
	chartTag    = "v2.3.0"
	chartCommon = "kind: ConfigMap\nkind: ServiceAccount\nrunAsNonRoot: true\nreadOnlyRootFilesystem: true\n" +
		"runAsUser: 65532\nrunAsGroup: 65532\nterminationGracePeriodSeconds: 600\n" +
		"allowPrivilegeEscalation: false\ntype: RuntimeDefault\nautomountServiceAccountToken: false\ndrop: [\"ALL\"]\n"
	chartDaemon = chartCommon + "kind: Deployment\nkind: Service\npath: /live\npath: /ready\n" +
		"GEOROUTE_REFRESH_INTERVAL: 12h\nGEOROUTE_READY_MAX_AGE: \"24h\"\nGEOROUTE_HTTP_ADDR: \":9090\"\n"
	chartCron = chartCommon + "kind: CronJob\nconcurrencyPolicy: Forbid\nbackoffLimit: 0\n"
	chartFull = chartDaemon + "kind: ServiceMonitor\nkind: NetworkPolicy\nkind: PodDisruptionBudget\npath: /metrics\n"
)

func helmFixture(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GITHUB_REPOSITORY", "")
	t.Setenv("EXPECTED_TAG", "")
	t.Setenv("GORELEASER_CURRENT_TAG", "")
	t.Setenv("DOCKER_CONFIG", "")
	t.Setenv("HOME", t.TempDir())
	packageFixture(t, helmChart+"/Chart.yaml", []byte("name: georoute\n"))
}

func TestHelmCheck(t *testing.T) {
	helmFixture(t)
	for _, tc := range []struct {
		failure      error
		name, output string
		wantOK       bool
	}{
		{errHelmExit, "schema", "schema(s): at '/mode': invalid", true},
		{nil, "accepted", "", false},
		{errHelmExit, "wrong field", "schema(s): at '/image': invalid", false},
		{errHelmExit, "template failure", "render error", false},
		{os.ErrNotExist, "start failure", "schema(s): at '/mode'", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			runner := func(_ context.Context, bin string, args ...string) (string, error) {
				calls = append(calls, bin+" "+strings.Join(args, " "))
				switch len(calls) {
				case 1:
					return "", nil
				case 2:
					return chartDaemon, nil
				case 3:
					return chartCron, nil
				case 4:
					return chartFull, nil
				default:
					return tc.output, tc.failure
				}
			}
			err := runHelm(t.Context(), []string{"helm-check", "-helm-bin", "custom"}, runner)
			if (err == nil) != tc.wantOK {
				t.Fatalf("check: %v", err)
			}
			prefix := "custom template georoute " + helmChart
			want := []string{
				"custom lint --strict " + helmChart, prefix, prefix + " --set mode=cronjob",
				prefix + " --set serviceMonitor.enabled=true --set networkPolicy.enabled=true --set podDisruptionBudget.enabled=true",
				prefix + " --set mode=invalid",
			}
			if !slices.Equal(calls, want) {
				t.Fatalf("calls %v, want %v", calls, want)
			}
		})
	}
	for _, rendered := range []string{
		strings.Replace(chartDaemon, "kind: Service\n", "", 1),
		strings.Replace(chartDaemon, "runAsNonRoot: true", "runAsNonRoot: false", 1),
		strings.Replace(chartDaemon, "readOnlyRootFilesystem: true", "", 1),
		strings.Replace(chartDaemon, "runAsUser: 65532", "runAsUser: 0", 1),
		strings.Replace(chartDaemon, "runAsGroup: 65532", "runAsGroup: 0", 1),
		strings.Replace(chartDaemon, "terminationGracePeriodSeconds: 600", "", 1),
		strings.Replace(chartDaemon, "24h", "1h", 1),
		chartDaemon + "kind: CronJob\n",
	} {
		if err := checkRendered(rendered, false, false); err == nil {
			t.Fatalf("accepted %s", rendered)
		}
	}
	if err := checkRendered(strings.Replace(chartCron, "backoffLimit: 0", "backoffLimit: 1", 1), true, false); err == nil {
		t.Fatal("accepted CronJob retries")
	}
	for _, extra := range []string{
		"kind: Service", "kind: Deployment", "GEOROUTE_HTTP_ADDR: :9090",
		"GEOROUTE_REFRESH_INTERVAL: 12h", "GEOROUTE_READY_MAX_AGE: 12h",
	} {
		if err := checkRendered(chartCron+extra, true, false); err == nil {
			t.Fatalf("accepted %s", extra)
		}
	}
	if err := checkRendered(chartDaemon, false, true); err == nil {
		t.Fatal("accepted missing observability objects")
	}
}

func TestHelmInvalidInput(t *testing.T) {
	helmFixture(t)
	t.Setenv("GITHUB_REPOSITORY", "ioplane/georoute")
	t.Setenv("GITHUB_TOKEN", "test")
	for _, args := range [][]string{
		{"helm-check", "-bad"},
		{"helm-check", "extra"},
		{"helm-check", "-helm-bin", ""},
		{"helm-check", "-chart", "missing"},
		{"helm-check", "-chart", "-bad"},
		{"helm-check", "-chart", "foo/../" + helmChart},
		{"helm-check", "-chart", "deploy"},
		{helmPublish},
		{helmPublish, "-tag", "2.3.0"},
		{helmPublish, "-tag", "v02.3.0"},
		{helmPublish, "-tag", "v2.3.0-01"},
		{helmPublish, "-tag", " v2.3.0"},
		{helmPublish, "-tag", chartTag, "-registry", "https://example.org"},
		{helmPublish, "-tag", chartTag, "-digest-out", "../digest"},
		{helmPublish, "-tag", chartTag, "-digest-out", "./dist/helm/" + chartName},
		{helmPublish, "-tag", chartTag, "-digest-out", "dist/helm/" + chartName + ".sha256"},
		{helmPublish, "-tag", chartTag, "-out-dir", "-flag"},
		{helmPublish, "-tag", chartTag, "-digest-out", "deploy"},
	} {
		if err := runHelm(t.Context(), args, nil); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	if err := os.Symlink("deploy", "linked"); err != nil {
		t.Fatal(err)
	}
	if err := validateChart("linked/helm/georoute"); err == nil {
		t.Fatal("accepted symlink ancestor")
	}
	if err := os.Symlink("Chart.yaml", helmChart+"/values.yaml"); err != nil {
		t.Fatal(err)
	}
	if err := validateChart(helmChart); err == nil {
		t.Fatal("accepted nested symlink")
	}
}

func TestHelmExecution(t *testing.T) {
	helmFixture(t)
	if err := run([]string{"helm-check", "-helm-bin", "./missing"}, "", ""); err == nil {
		t.Fatal("missing binary")
	}
	if err := run([]string{helmPublish, "-tag", "invalid"}, "", ""); !errors.Is(err, errInvalidReleaseTag) {
		t.Fatal(err)
	}
	if _, err := executeHelm(t.Context(), "git", "--version"); err != nil {
		t.Fatal(err)
	}
	if _, err := executeHelm(t.Context(), "git", "--invalid-option"); !errors.Is(err, errHelmExit) {
		t.Fatal(err)
	}
	var output helmOutput
	if _, err := output.Write(make([]byte, maxDocumentBytes+1)); err == nil {
		t.Fatal("accepted oversized output")
	}
}

func TestHelmDigest(t *testing.T) {
	hex := strings.Repeat("ab", 32)
	line := "Digest: sha256:" + hex
	got, err := helmDigest("Pushed: example.org/charts/georoute:2.3.0\r\n" + line + "\r\n")
	if got != hex || err != nil {
		t.Fatalf("digest %q, %v", got, err)
	}
	for _, out := range []string{
		"", "sha256:" + hex, line + "x", line[:len(line)-1], "Digest: sha256:" + strings.Repeat("z", 64),
		"Digest: sha512:" + hex, "ignored " + line, line + "\n" + line, line + "\nDigest: broken",
	} {
		if _, err := helmDigest(out); !errors.Is(err, errInvalidDigest) {
			t.Fatalf("accepted %q", out)
		}
	}
}

func TestHelmPublish(t *testing.T) {
	for _, source := range []string{"EXPECTED_TAG", "GORELEASER_CURRENT_TAG", "flag"} {
		t.Run(source, func(t *testing.T) {
			helmFixture(t)
			args := []string{helmPublish, "-upload-release=false"}
			push := []string{"push", "dist/helm/" + chartName, helmRegistry}
			if source == "flag" {
				args = append(args, "-tag", chartTag)
			} else {
				t.Setenv(source, chartTag)
				dir := filepath.Join(os.Getenv("HOME"), ".docker")
				if source == "EXPECTED_TAG" {
					t.Setenv("GORELEASER_CURRENT_TAG", "v1.0.0")
					dir = t.TempDir()
					t.Setenv("DOCKER_CONFIG", dir)
				}
				config := filepath.Join(dir, "config.json")
				packageFixture(t, config, []byte("{}"))
				push = append(push, "--registry-config", config)
			}
			archive := []byte("packaged chart")
			digest := strings.Repeat("1", 64)
			var calls int
			runner := func(_ context.Context, bin string, args ...string) (string, error) {
				calls++
				want := []string{"package", "--version", "2.3.0", "--app-version", "2.3.0", "--destination", "dist/helm", helmChart}
				if calls == 2 {
					want = push
				}
				if bin != "helm" || !slices.Equal(args, want) {
					t.Fatalf("unexpected invocation: %s %v", bin, args)
				}
				if calls == 1 {
					packageFixture(t, "dist/helm/"+chartName, archive)
					return "", nil
				}
				return "Digest: sha256:" + digest + "\n", nil
			}
			if err := runHelm(t.Context(), args, runner); err != nil {
				t.Fatal(err)
			}
			if calls != 2 {
				t.Fatalf("calls %d", calls)
			}
			want := fmt.Sprintf("%x  %s\n", sha256.Sum256(archive), chartName)
			if got := string(packageBytes(t, "dist/helm/"+chartName+".sha256")); got != want {
				t.Fatalf("checksum %q", got)
			}
			if got := string(packageBytes(t, "dist/helm-digests.txt")); got != digest+"  ghcr.io/ioplane/charts/georoute:2.3.0\n" {
				t.Fatalf("digest %q", got)
			}
		})
	}
}

func TestHelmPublishRequiresReleaseCredentials(t *testing.T) {
	helmFixture(t)
	for _, tc := range []struct{ repo, token, field string }{
		{"", "test", "GITHUB_REPOSITORY"},
		{"owner/repo/extra", "test", "GITHUB_REPOSITORY"},
		{"ioplane/georoute", "", "GITHUB_TOKEN"},
		{"ioplane/georoute", "  ", "GITHUB_TOKEN"},
		{"ioplane/georoute", "bad\ntoken", "GITHUB_TOKEN"},
		{"ioplane/georoute", "bad token", "GITHUB_TOKEN"},
		{"ioplane/georoute", "bad\x7ftoken", "GITHUB_TOKEN"},
	} {
		t.Setenv("GITHUB_REPOSITORY", tc.repo)
		t.Setenv("GITHUB_TOKEN", tc.token)
		runner := func(_ context.Context, _ string, args ...string) (string, error) {
			t.Fatalf("unexpected Helm call: %v", args)
			return "", nil
		}
		err := runHelm(t.Context(), []string{helmPublish, "-tag", chartTag, "-upload-release=true"}, runner)
		if !errors.Is(err, errPublishRelease) || !strings.Contains(err.Error(), tc.field) {
			t.Fatalf("expected %s validation error, got %v", tc.field, err)
		}
	}
}

func TestHelmPublishFailures(t *testing.T) {
	for _, step := range []string{"package", "missing", "stale", "symlink", "provenance", "push", "digest"} {
		t.Run(step, func(t *testing.T) {
			helmFixture(t)
			t.Setenv("GITHUB_REPOSITORY", "ioplane/georoute")
			t.Setenv("GITHUB_TOKEN", "test")
			path := "output/" + chartName
			if step == "stale" {
				packageFixture(t, path, []byte("stale"))
			}
			packageFixture(t, "digests", []byte("previous"))
			runner := func(_ context.Context, _ string, args ...string) (string, error) {
				if args[0] == step {
					return "", errHelmExit
				}
				if args[0] == "package" {
					switch step {
					case "missing":
						return "", nil
					case "stale":
						t.Fatal("reused stale path")
					case "symlink":
						if err := os.Symlink("elsewhere", path); err != nil {
							t.Fatal(err)
						}
					default:
						packageFixture(t, path, []byte("archive"))
						if step == "provenance" {
							packageFixture(t, path+".prov", []byte("unexpected"))
						}
					}
				} else if step != "digest" {
					t.Fatalf("unexpected push after %s", step)
				}
				return "", nil
			}
			err := runHelm(t.Context(), []string{helmPublish, "-tag", chartTag, "-out-dir", "output", "-digest-out", "digests"}, runner)
			if err == nil {
				t.Fatal("expected failure")
			}
			if step == "provenance" && !strings.Contains(err.Error(), chartName+".prov") {
				t.Fatalf("unexpected provenance error: %v", err)
			}
			if got := string(packageBytes(t, "digests")); got != "previous" {
				t.Fatalf("digest replaced: %s", got)
			}
		})
	}
}

func TestUploadChartRelease(t *testing.T) {
	const path = "/repos/ioplane/georoute/releases/"
	const releaseResponse = `{"id":42,"tag_name":"v2.3.0","draft":false,"assets":[
		{"id":5,"name":"SHA256SUMS"},{"id":6,"name":"georoute-2.3.0.tgz"},{"id":7,"name":"georoute-2.3.0.tgz.sha256"}]}`
	for _, tc := range []struct {
		name, response string
		failAt         int
		wantCalls      int
	}{
		{"replace", releaseResponse, 0, 5},
		{"create", `{"id":42,"tag_name":"v2.3.0","draft":false,"assets":[]}`, 0, 3},
		{"lookup", releaseResponse, 1, 1},
		{"delete", releaseResponse, 2, 2},
		{"upload", releaseResponse, 3, 3},
		{"checksum", releaseResponse, 5, 5},
		{"bad JSON", "{", 0, 1},
		{"draft", strings.Replace(releaseResponse, "false", "true", 1), 0, 1},
		{"wrong tag", strings.Replace(releaseResponse, chartTag, "v2.2.1", 1), 0, 1},
		{"bad asset", strings.Replace(releaseResponse, "6,", "0,", 1), 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls = append(calls, r.Method+" "+r.URL.RequestURI())
				if r.Header.Get("Authorization") != "Bearer test" {
					t.Error("wrong authorization")
				}
				if len(calls) == tc.failAt {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				switch r.Method {
				case http.MethodGet:
					if _, err := io.WriteString(w, tc.response); err != nil {
						t.Error(err)
					}
				case http.MethodDelete:
					w.WriteHeader(http.StatusNoContent)
				case http.MethodPost:
					b, err := io.ReadAll(r.Body)
					if err != nil || string(b) != r.URL.Query().Get("name") || r.Header.Get("Content-Type") != "application/octet-stream" {
						t.Errorf("bad upload %q, %v", b, err)
					}
					w.WriteHeader(http.StatusCreated)
				default:
					t.Errorf("unexpected method %s", r.Method)
				}
			}))
			client := releaseAssets{api: srv.URL, uploads: srv.URL, repo: "ioplane/georoute", token: "test"}
			err := client.upload(t.Context(), chartTag, releaseFile{chartName, []byte(chartName)},
				releaseFile{chartName + ".sha256", []byte(chartName + ".sha256")})
			srv.Close()
			wantOK := tc.name == "create" || tc.name == "replace"
			if (err == nil) != wantOK {
				t.Fatalf("upload error: %v", err)
			}
			post := "POST " + path + "42/assets?name=" + chartName
			want := []string{"GET " + path + "tags/" + chartTag, "DELETE " + path + "assets/6", post, "DELETE " + path + "assets/7", post + ".sha256"}
			if tc.name == "create" {
				want = []string{want[0], post, post + ".sha256"}
			}
			if !slices.Equal(calls, want[:tc.wantCalls]) {
				t.Fatalf("calls: %v", calls)
			}
		})
	}
}

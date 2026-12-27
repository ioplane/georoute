package main

import (
	"context"
	"errors"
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
	sumPath   = "dist/SHA256SUMS"
	imagePath = "dist/digests.txt"
	chartPath = "dist/helm-digests.txt"
	chartSum  = "dist/helm/" + chartName + ".sha256"
	imageHash = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"
	chartHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func signingFixture(t *testing.T, helm bool) []string {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("EXPECTED_TAG", chartTag)
	t.Setenv("GORELEASER_CURRENT_TAG", "v2.2.1")
	t.Setenv("GITHUB_REPOSITORY", "ioplane/georoute")
	t.Setenv("GITHUB_TOKEN", "test")
	packageFixture(t, sumPath, []byte(imageHash+"  georoute_2.3.0_linux_arm64.tar.gz\n"+chartHash+"  archive.spdx.json\n"))
	packageFixture(t, imagePath, []byte(imageHash+"  "+imageRepo+":v2.3.0\nsha256:"+imageHash+"  "+imageRepo+":2.3.0\n"+imageHash+"  "+imageRepo+":latest\n"))
	args := []string{"-checksums", sumPath, "-oci-digests", imagePath}
	if helm {
		packageFixture(t, chartSum, []byte(chartHash+"  "+chartName+"\n"))
		packageFixture(t, chartPath, []byte(chartHash+"  "+chartRepo+":2.3.0\n"))
		args = append(args, "-helm-digests", chartPath, "-helm-dir", "dist/helm")
	}
	return args
}

func fakeCosign(t *testing.T, calls *[]string) cosignRunner {
	t.Helper()
	return func(_ context.Context, bin string, args ...string) error {
		if args[0] == "sign-blob" {
			path := args[4]
			want := []string{"sign-blob", "--yes", "--bundle", path + bundleSuffix, path}
			if !slices.Equal(args, want) {
				t.Fatalf("sign-blob arguments: %v", args)
			}
			original := sumPath
			if filepath.Base(path) == chartName+".sha256" {
				original = chartSum
			}
			if !slices.Equal(packageBytes(t, original), packageBytes(t, path)) {
				t.Fatal("signed different bytes")
			}
			packageFixture(t, args[3], []byte(filepath.Base(args[3])))
			args = []string{"sign-blob", filepath.Base(path)}
		}
		*calls = append(*calls, bin+" "+strings.Join(args, " "))
		return nil
	}
}

func TestCosignRelease(t *testing.T) {
	const path = "/repos/ioplane/georoute/releases/"
	const release = `{"id":42,"tag_name":"v2.3.0","draft":false,"assets":[{"id":4,"name":"SHA256SUMS"},{"id":5,"name":"SHA256SUMS.sigstore.json"},{"id":6,"name":"georoute-2.3.0.tgz.sha256.sigstore.json"}]}`
	for _, mode := range []string{"create", "replace", "pre-helm", "upload-error"} {
		t.Run(mode, func(t *testing.T) {
			helm := mode != "pre-helm"
			args := signingFixture(t, helm)
			var commands, requests []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests = append(requests, r.Method+" "+r.URL.RequestURI())
				if r.Header.Get("Authorization") != "Bearer test" {
					t.Error("wrong authorization")
				}
				switch r.Method {
				case http.MethodGet:
					payload := release
					if mode == "create" {
						payload = `{"id":42,"tag_name":"v2.3.0","draft":false,"assets":[]}`
					}
					if _, err := io.WriteString(w, payload); err != nil {
						t.Error(err)
					}
				case http.MethodDelete:
					w.WriteHeader(http.StatusNoContent)
				case http.MethodPost:
					data, err := io.ReadAll(r.Body)
					if err != nil || string(data) != r.URL.Query().Get("name") {
						t.Errorf("bad bundle %q: %v", data, err)
					}
					if mode == "upload-error" {
						w.WriteHeader(http.StatusBadGateway)
						return
					}
					w.WriteHeader(http.StatusCreated)
				default:
					t.Errorf("unexpected method %s", r.Method)
				}
			}))
			client := releaseAssetsFromEnv()
			client.api, client.uploads = srv.URL, srv.URL
			err := runCosign(t.Context(), args, fakeCosign(t, &commands), client)
			srv.Close()
			if mode == "upload-error" {
				if !errors.Is(err, errPublishRelease) || !strings.Contains(err.Error(), "502") {
					t.Fatalf("upload: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			want := []string{"cosign sign-blob SHA256SUMS"}
			if helm {
				want = append(want, "cosign sign-blob "+chartName+".sha256")
			}
			want = append(want, "cosign sign --yes "+imageRepo+"@sha256:"+imageHash)
			if helm {
				want = append(want, "cosign sign --yes "+chartRepo+"@sha256:"+chartHash)
			}
			if !slices.Equal(commands, want) {
				t.Fatalf("commands: %v", commands)
			}
			post := "POST " + path + "42/assets?name="
			want = []string{
				"GET " + path + "tags/" + chartTag, "DELETE " + path + "assets/5", post + "SHA256SUMS.sigstore.json",
				"DELETE " + path + "assets/6", post + chartName + ".sha256.sigstore.json",
			}
			switch mode {
			case "create":
				want = []string{want[0], want[2], want[4]}
			case "pre-helm", "upload-error":
				want = want[:3]
			}
			if !slices.Equal(requests, want) {
				t.Fatalf("requests: %v", requests)
			}
		})
	}
}

func TestSigningRefsRegistryPort(t *testing.T) {
	const repo = "localhost:5000/ioplane/georoute"
	t.Chdir(t.TempDir())
	tag, err := parseSemverTag(chartTag)
	if err != nil {
		t.Fatal(err)
	}
	line := imageHash + "  " + repo
	packageFixture(t, imagePath, []byte(line+":v2.3.0\n"+line+":2.3.0\n"+line+":latest\n"))
	allowed := signingRepos{image: repo}
	refs, err := signingRefs(imagePath, "", tag, allowed)
	if err != nil || !slices.Equal(refs, []string{repo + "@sha256:" + imageHash}) {
		t.Fatalf("deduplicated references = %v, error = %v", refs, err)
	}
	packageFixture(t, imagePath, []byte(line))
	refs, err = signingRefs(imagePath, "", tag, allowed)
	if err != nil || !slices.Equal(refs, []string{repo + "@sha256:" + imageHash}) {
		t.Fatalf("untagged reference = %v, error = %v", refs, err)
	}
	packageFixture(t, imagePath, []byte(line+"\n"+line+"-other:latest"))
	if refs, err = signingRefs(imagePath, "", tag, allowed); !errors.Is(err, errInvalidDigest) || refs != nil {
		t.Fatalf("accepted unlisted repository: %v, error = %v", refs, err)
	}
}

func TestCosignLocal(t *testing.T) {
	args := signingFixture(t, false)
	t.Setenv("EXPECTED_TAG", "")
	t.Setenv("GORELEASER_CURRENT_TAG", chartTag)
	packageFixture(t, chartSum, []byte(chartHash+"  "+chartName))
	packageFixture(t, imagePath, []byte(imageHash+"  "+imageRepo+"\n"+chartHash+"  "+imageRepo+":latest"))
	args = append(args, "-helm-checksum", chartSum, "-upload-release=false", "-cosign-bin", "custom")
	for range 2 {
		var calls []string
		if err := runCosign(t.Context(), args, fakeCosign(t, &calls), releaseAssets{}); err != nil {
			t.Fatal(err)
		}
		if len(calls) != 4 || calls[3] != "custom sign --yes "+imageRepo+"@sha256:"+chartHash {
			t.Fatalf("calls: %v", calls)
		}
		for _, path := range []string{sumPath, chartSum} {
			if got := string(packageBytes(t, path+bundleSuffix)); got != filepath.Base(path)+bundleSuffix {
				t.Fatalf("wrong bundle: %s", got)
			}
		}
	}
}

func TestCosignPreflight(t *testing.T) {
	for _, tc := range []struct {
		name, key, value string
	}{
		{"missing token", "GITHUB_TOKEN", ""},
		{"newline", "GITHUB_TOKEN", "bad\ntoken"},
		{"space", "GITHUB_TOKEN", "bad token"},
		{"non-ASCII", "GITHUB_TOKEN", "bad\x7f"},
		{"missing repo", "GITHUB_REPOSITORY", ""},
		{"bad repo", "GITHUB_REPOSITORY", "owner/../repo"},
		{"invalid tag", "EXPECTED_TAG", "v02.3.0"},
		{"padded tag", "EXPECTED_TAG", chartTag + " "},
		{"empty", imagePath, ""},
		{"blank", imagePath, "\n"},
		{"short", imagePath, "sha256:abc  " + imageRepo},
		{"invalid hex", imagePath, "z" + imageHash[1:] + "  " + imageRepo},
		{"extra field", imagePath, imageHash + "  " + imageRepo + "  other"},
		{"wrong registry", imagePath, imageHash + "  example.org/other:latest"},
		{"unlisted port", imagePath, imageHash + "  localhost:5000/ioplane/georoute:v2.3.0"},
		{"empty tag", imagePath, imageHash + "  " + imageRepo + ":"},
		{"multiple tags", imagePath, imageHash + "  " + imageRepo + ":v2.3.0:latest"},
		{"chart latest", chartPath, chartHash + "  " + chartRepo + ":latest"},
		{"late error", imagePath, imageHash + "  " + imageRepo + "\nbad"},
		{"wrong tag", chartPath, chartHash + "  " + chartRepo + ":2.2.0"},
		{"wrong repo", chartPath, chartHash + "  " + imageRepo},
		{"invalid archive", chartSum, chartHash + "  other.tgz"},
		{"invalid checksum", sumPath, "not a checksum"},
		{"oversized", imagePath, strings.Repeat("a", maxManualBytes+1)},
		{"missing", sumPath, ""},
		{"symlink", chartPath, ""},
		{"unsafe output", chartSum + bundleSuffix, ""},
		{"directory", chartSum, ""},
		{"missing flag", "-checksums", ""},
		{"bad directory", "-helm-dir", "../helm"},
		{"ambiguous", "-helm-checksum", chartSum},
		{"unknown", "-bad", "true"},
		{"bundle collision", "-oci-digests", sumPath + bundleSuffix},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := signingFixture(t, true)
			switch {
			case tc.name == "bundle collision":
				packageFixture(t, tc.value, packageBytes(t, imagePath))
				args = append(args, tc.key, tc.value)
			case strings.HasPrefix(tc.key, "-"):
				args = append(args, tc.key, tc.value)
			case !strings.HasPrefix(tc.key, "dist/"):
				t.Setenv(tc.key, tc.value)
			case tc.name == "missing", tc.name == "directory":
				if err := os.Remove(tc.key); err != nil {
					t.Fatal(err)
				}
				if tc.name == "directory" {
					if err := os.Mkdir(tc.key, 0o700); err != nil {
						t.Fatal(err)
					}
				}
			case tc.name == "symlink", tc.name == "unsafe output":
				if tc.name == "symlink" {
					if err := os.Rename(tc.key, tc.key+".real"); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Symlink(filepath.Base(tc.key)+".real", tc.key); err != nil {
					t.Fatal(err)
				}
			default:
				packageFixture(t, tc.key, []byte(tc.value))
			}
			runner := func(context.Context, string, ...string) error {
				t.Fatal("preflight ran cosign")
				return nil
			}
			if err := runCosign(t.Context(), args, runner, releaseAssetsFromEnv()); err == nil {
				t.Fatal("accepted invalid input")
			}
		})
	}
}

func TestCosignFailure(t *testing.T) {
	args := signingFixture(t, false)
	for _, step := range []string{"sign-blob", "sign", "missing bundle"} {
		t.Run(step, func(t *testing.T) {
			var calls []string
			runner := func(ctx context.Context, bin string, argv ...string) error {
				if argv[0] == step {
					return os.ErrPermission
				}
				if step == "missing bundle" {
					return nil
				}
				return fakeCosign(t, &calls)(ctx, bin, argv...)
			}
			want := os.ErrPermission
			if step == "missing bundle" {
				want = os.ErrNotExist
			}
			if err := runCosign(t.Context(), args, runner, releaseAssetsFromEnv()); !errors.Is(err, want) {
				t.Fatalf("got %v, want %v", err, want)
			}
		})
	}
	args = append(args, "-upload-release=false", "-cosign-bin", "./missing")
	if err := run(append([]string{"cosign-sign"}, args...), "", ""); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing binary: %v", err)
	}
}

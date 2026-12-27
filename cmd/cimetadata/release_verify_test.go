package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func gitExecInDir(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), "git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Pavel Lavrukhin",
		"GIT_AUTHOR_EMAIL=46395539+dantte-lp@users.noreply.github.com",
		"GIT_COMMITTER_NAME=Pavel Lavrukhin",
		"GIT_COMMITTER_EMAIL=46395539+dantte-lp@users.noreply.github.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v (%s)", args, dir, err, out)
	}

	return strings.TrimSpace(string(out))
}

func TestVerifyPendingReleaseAndLiveRemoteTip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	bareOrigin := t.TempDir()
	gitExecInDir(t, bareOrigin, "init", "--bare", "-b", "main")

	writerClone := t.TempDir()
	gitExecInDir(t, writerClone, "init", "-b", "main")
	gitExecInDir(t, writerClone, "remote", "add", "origin", bareOrigin)

	writeManifest := func(ver string) {
		t.Helper()
		if err := os.WriteFile(
			filepath.Join(writerClone, manifestFilePath),
			[]byte(fmt.Sprintf("{\".\": %q}\n", ver)),
			0o600,
		); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(
			filepath.Join(writerClone, changelogFilePath),
			[]byte(fmt.Sprintf("# Changelog\n\n## [%s] (2026-12-27)\n\n### Features\n\n* verified release\n", ver)),
			0o600,
		); err != nil {
			t.Fatal(err)
		}
	}

	writeManifest("2.1.0")
	gitExecInDir(t, writerClone, "add", manifestFilePath, changelogFilePath)
	gitExecInDir(t, writerClone, "commit", "-m", "chore(main): release 2.1.0")
	sha210 := gitExecInDir(t, writerClone, "rev-parse", "HEAD")
	gitExecInDir(t, writerClone, "tag", "v2.1.0", sha210)

	writeManifest("2.2.0")
	gitExecInDir(t, writerClone, "add", manifestFilePath, changelogFilePath)
	gitExecInDir(t, writerClone, "commit", "-m", "chore(main): release 2.2.0")
	shaA := gitExecInDir(t, writerClone, "rev-parse", "HEAD")
	gitExecInDir(t, writerClone, "push", "origin", "main", "--tags")

	// CI checkout clones origin at commit A.
	ciClone := t.TempDir()
	gitExecInDir(t, ciClone, "clone", bareOrigin, ".")
	if err := verifyPendingReleaseHead(ctx, ciClone); err != nil {
		t.Fatalf("verifyPendingReleaseHead at commit A failed: %v", err)
	}

	tipFile := filepath.Join(t.TempDir(), "tip_ok.txt")
	if err := verifyRemoteMainTip(ctx, ciClone, "origin", "refs/heads/main", shaA, tipFile); err != nil {
		t.Fatalf("verifyRemoteMainTip matching live remote failed: %v", err)
	}
	if data, _ := os.ReadFile(tipFile); !strings.Contains(string(data), "current_tip=true") {
		t.Fatalf("expected current_tip=true, got %q", string(data))
	}

	// H1 regression: bare origin advances to commit B AFTER ciClone checked out commit A (without git fetch in ciClone).
	gitExecInDir(t, writerClone, "commit", "--allow-empty", "-m", "fix(ci): concurrent push B after checkout")
	gitExecInDir(t, writerClone, "push", "origin", "main")

	tipStaleFile := filepath.Join(t.TempDir(), "tip_stale.txt")
	if err := verifyRemoteMainTip(ctx, ciClone, "origin", "refs/heads/main", shaA, tipStaleFile); err != nil {
		t.Fatalf("verifyRemoteMainTip after remote advanced failed: %v", err)
	}
	if data, _ := os.ReadFile(tipStaleFile); !strings.Contains(string(data), "current_tip=false") {
		t.Fatalf("expected live ls-remote to detect remote advancement (current_tip=false), got %q", string(data))
	}

	// Despite origin/main advancing to B, publishVerifiedRelease on ciClone MUST bind tag v2.2.0 strictly to shaA
	// AND transition PR #44's label from "autorelease: pending" to "autorelease: tagged" so commit B passes verify!
	var (
		taggedSHA, releaseCommitish atomic.Value
		pr44Pending                 atomic.Bool
		addedTaggedLabel            atomic.Bool
	)
	pr44Pending.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/ioplane/georoute/git/ref/tags/v2.2.0":
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/ioplane/georoute/git/refs":
			var req map[string]string
			_ = json.NewDecoder(r.Body).Decode(&req)
			taggedSHA.Store(req["sha"])
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/ioplane/georoute/releases":
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			releaseCommitish.Store(req["target_commitish"])
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/ioplane/georoute/issues":
			w.WriteHeader(http.StatusOK)
			if pr44Pending.Load() {
				_, _ = w.Write([]byte(`[{"number":44,"pull_request":{"url":"x"}}]`))
			} else {
				_, _ = w.Write([]byte(`[]`))
			}
		case r.Method == http.MethodGet && r.URL.Path == "/repos/ioplane/georoute/pulls/44":
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `{"merged":true,"merge_commit_sha":%q}`, shaA)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/ioplane/georoute/issues/44/labels":
			addedTaggedLabel.Store(true)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[{"name":"autorelease: tagged"}]`))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/repos/ioplane/georoute/issues/44/labels/"):
			pr44Pending.Store(false)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	pubOut := filepath.Join(t.TempDir(), "pub_out.txt")
	if err := publishVerifiedRelease(ctx, publishReleaseOpts{
		repoDir:         ciClone,
		verifiedMainSHA: shaA,
		githubOutput:    pubOut,
		githubRepo:      "ioplane/georoute",
		githubToken:     "tok",
		githubAPIBase:   srv.URL,
	}); err != nil {
		t.Fatalf("publishVerifiedRelease failed: %v", err)
	}
	if gotTagSHA, _ := taggedSHA.Load().(string); gotTagSHA != shaA {
		t.Fatalf("tag bound to %q, want verified shaA %q", gotTagSHA, shaA)
	}
	if gotRelSHA, _ := releaseCommitish.Load().(string); gotRelSHA != shaA {
		t.Fatalf("release target_commitish = %q, want verified shaA %q", gotRelSHA, shaA)
	}
	pubBytes, _ := os.ReadFile(pubOut)
	if !strings.Contains(string(pubBytes), "release_created=true") ||
		!strings.Contains(string(pubBytes), "tag_name=v2.2.0") {
		t.Fatalf("unexpected publish GITHUB_OUTPUT: %q", string(pubBytes))
	}

	// B3 Scenario A -> B without tag on A: verifyPendingReleaseHead on writerClone (at B) MUST fail closed!
	if err := verifyPendingReleaseHead(ctx, writerClone); !errors.Is(err, errStalePendingRelease) {
		t.Fatalf("expected errStalePendingRelease on untagged A->B, got %v", err)
	}

	// Full lifecycle A-published -> B-verified: once v2.2.0 tag exists on A and PR #44 was relabeled
	// "autorelease: tagged" (pending removed), verifyPendingReleaseHeadWithOpts on B MUST succeed!
	if !addedTaggedLabel.Load() || pr44Pending.Load() {
		t.Fatalf("expected PR #44 label transition pending->tagged, added=%v pending=%v",
			addedTaggedLabel.Load(), pr44Pending.Load())
	}
	gitExecInDir(t, writerClone, "tag", "v2.2.0", shaA)
	if err := verifyPendingReleaseHeadWithOpts(ctx, pendingReleaseOpts{
		repoDir:       writerClone,
		githubRepo:    "ioplane/georoute",
		githubToken:   "tok",
		githubAPIBase: srv.URL,
	}); err != nil {
		t.Fatalf("verifyPendingReleaseHeadWithOpts on commit B after A published v2.2.0 failed: %v", err)
	}
}

func TestPaginatedPendingAutoreleasePRsAndNullDraftGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	gitExecInDir(t, dir, "init", "-b", "main")
	gitExecInDir(t, dir, "commit", "--allow-empty", "-m", "feat: base commit")
	headSHA := gitExecInDir(t, dir, "rev-parse", "HEAD")

	gitExecInDir(t, dir, "tag", "v2.2.2-rc.1", headSHA)
	gitExecInDir(t, dir, "tag", "v2.2.2-rc.2", headSHA)
	gitExecInDir(t, dir, "tag", "v2.2.2", headSHA)

	// H2: Page 1 returns PR #10 (merged at headSHA) + Link rel="next" to page 2;
	// Page 2 returns PR #11 with merged=true and merge_commit_sha=null -> MUST fail closed!
	var (
		mux           http.ServeMux
		visitedPage3  atomic.Bool
		visitedPage99 atomic.Bool
	)
	srv := httptest.NewServer(&mux)
	defer srv.Close()

	mux.HandleFunc("/repos/ioplane/georoute/issues", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("page") {
		case "99":
			visitedPage99.Store(true)
			w.WriteHeader(http.StatusInternalServerError)
		case "2":
			// RFC 8288 §3.1-§3.3 + RFC 3986 §4.2: empty <>, duplicate rel (second rel=next MUST be ignored),
			// mismatched anchor="/other" (MUST be skipped), and relative URI reference <?page=3>; rel=next!
			w.Header().Add("Link", "<>; rel=self, <?page=99>; rel=next; anchor=\"/other\"")
			w.Header().Add("Link", "<https://example.invalid/wrong>; rel=prev; rel=next, <?page=3>; rel=next")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[]`))
		case "3":
			visitedPage3.Store(true)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[{"number":11,"pull_request":{"url":"x"}}]`))
		default:
			// First Link header uses space-separated relation tokens rel="next last" (RFC 8288 §3.3).
			nextLink := fmt.Sprintf("<%s/repos/ioplane/georoute/issues?page=2>; rel=\"next last\"", srv.URL)
			w.Header().Set("Link", nextLink)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[{"number":10,"pull_request":{"url":"x"}}]`))
		}
	})
	mux.HandleFunc("/repos/ioplane/georoute/pulls/10", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `{"merged":true,"merge_commit_sha":%q}`, headSHA)
	})
	mux.HandleFunc("/repos/ioplane/georoute/pulls/11", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"merged":true,"merge_commit_sha":null}`))
	})
	// H3: Missing draft field and draft:null MUST both be rejected!
	mux.HandleFunc("/repos/ioplane/georoute/releases/tags/v2.2.2-rc.1", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"tag_name":"v2.2.2-rc.1"}`))
	})
	mux.HandleFunc("/repos/ioplane/georoute/releases/tags/v2.2.2-rc.2", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"tag_name":"v2.2.2-rc.2","draft":null}`))
	})
	mux.HandleFunc("/repos/ioplane/georoute/releases/tags/v2.2.2", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"tag_name":"v2.2.2","draft":false}`))
	})

	err := verifyPendingReleaseHeadWithOpts(ctx, pendingReleaseOpts{
		repoDir:       dir,
		githubRepo:    "ioplane/georoute",
		githubToken:   "tok",
		githubAPIBase: srv.URL,
	})
	if !errors.Is(err, errStalePendingRelease) {
		t.Fatalf("expected paginated PR #11 with null merge_commit_sha to fail with errStalePendingRelease, got %v", err)
	}
	if !visitedPage3.Load() || visitedPage99.Load() {
		t.Fatalf("expected page 3 visited and page 99 skipped, got page3=%v page99=%v",
			visitedPage3.Load(), visitedPage99.Load())
	}

	for _, badDraftTag := range []string{"v2.2.2-rc.1", "v2.2.2-rc.2"} {
		err = verifyRecoveryTag(ctx, recoveryCheckOpts{
			repoDir:        dir,
			tag:            badDraftTag,
			mainRef:        "refs/heads/main",
			githubRepo:     "ioplane/georoute",
			githubAPIBase:  srv.URL,
			requireRelease: true,
		})
		if !errors.Is(err, errReleaseNotConfirmed) {
			t.Fatalf("tag %s with missing/null draft: err = %v, want errReleaseNotConfirmed", badDraftTag, err)
		}
	}

	err = verifyRecoveryTag(ctx, recoveryCheckOpts{
		repoDir:            dir,
		tag:                "v2.2.2",
		mainRef:            "refs/heads/main",
		expectedSHA:        headSHA,
		requireExpectedSHA: true,
		githubRepo:         "ioplane/georoute",
		githubAPIBase:      srv.URL,
		requireRelease:     true,
	})
	if err != nil {
		t.Fatalf("valid non-draft v2.2.2 failed: %v", err)
	}

	// H3 (SHA strictness): whitespace-padded, wrong-length, and non-hex merge_commit_sha MUST fail closed.
	for _, badSHA := range []string{" " + headSHA, headSHA + " ", headSHA[:39], strings.Repeat("g", 40)} {
		badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/repos/ioplane/georoute/issues" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`[{"number":12,"pull_request":{"url":"x"}}]`))

				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `{"merged":true,"merge_commit_sha":%q}`, badSHA)
		}))
		badErr := verifyPendingReleaseHeadWithOpts(ctx, pendingReleaseOpts{
			repoDir:       dir,
			githubRepo:    "ioplane/georoute",
			githubToken:   "tok",
			githubAPIBase: badSrv.URL,
		})
		badSrv.Close()
		if !errors.Is(badErr, errStalePendingRelease) {
			t.Fatalf("bad merge_commit_sha %q: err = %v, want errStalePendingRelease", badSHA, badErr)
		}
	}

	// O1 security check: cross-origin rel="next" Link header MUST fail closed without sending Bearer token abroad.
	crossSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Link", `<https://evil.invalid/repos/ioplane/georoute/issues?page=2>; rel="next"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer crossSrv.Close()
	crossErr := verifyPendingReleaseHeadWithOpts(ctx, pendingReleaseOpts{
		repoDir:       dir,
		githubRepo:    "ioplane/georoute",
		githubToken:   "tok",
		githubAPIBase: crossSrv.URL,
	})
	if !errors.Is(crossErr, errStalePendingRelease) {
		t.Fatalf("cross-origin Link err = %v, want errStalePendingRelease", crossErr)
	}

	// HTTP 302 redirect from GitHub API MUST be rejected without following Location or leaking Bearer token.
	var redirectFollowed atomic.Bool
	redirTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectFollowed.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirTarget.Close()
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirTarget.URL, http.StatusFound)
	}))
	defer redirSrv.Close()
	redirErr := verifyPendingReleaseHeadWithOpts(ctx, pendingReleaseOpts{
		repoDir:       dir,
		githubRepo:    "ioplane/georoute",
		githubToken:   "secret-bearer",
		githubAPIBase: redirSrv.URL,
	})
	if !errors.Is(redirErr, errGitHubRedirect) || redirectFollowed.Load() {
		t.Fatalf("redirect err = %v followed=%v, want errGitHubRedirect and followed=false",
			redirErr, redirectFollowed.Load())
	}
}

func TestRecoveryWorkflowSHA(t *testing.T) {
	dir := t.TempDir()
	gitExecInDir(t, dir, "init", "-b", "main")
	gitExecInDir(t, dir, "commit", "--allow-empty", "-m", "chore: release")
	gitExecInDir(t, dir, "tag", "-a", chartTag, "-m", "release")
	tagSHA := gitExecInDir(t, dir, "rev-parse", "HEAD")
	gitExecInDir(t, dir, "commit", "--allow-empty", "-m", "feat: after release")
	mainSHA := gitExecInDir(t, dir, "rev-parse", "HEAD")
	t.Setenv("RECOVERY_TAG", chartTag)
	t.Setenv("MAIN_BRANCH_REF", "refs/heads/main")
	t.Setenv("GITHUB_REPOSITORY", "")
	t.Setenv("EXPECTED_COMMIT_SHA", tagSHA)
	t.Setenv("REQUIRE_EXPECTED_SHA", "true")
	t.Setenv("REQUIRE_WORKFLOW_SHA_MATCH", "invalid")
	t.Setenv("GITHUB_OUTPUT", "")
	if err := verifyRecoveryTagFromEnv(t.Context(), dir); err == nil || !strings.Contains(err.Error(), "REQUIRE_WORKFLOW_SHA_MATCH") {
		t.Fatalf("expected invalid workflow SHA setting to fail, got %v", err)
	}
	t.Setenv("REQUIRE_WORKFLOW_SHA_MATCH", "true")

	for _, tc := range []struct{ name, sha string }{
		{"matching", tagSHA}, {"main", mainSHA}, {"missing", ""}, {"padded", tagSHA + " "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "output")
			t.Setenv("GITHUB_OUTPUT", out)
			t.Setenv("WORKFLOW_SHA", tc.sha)
			err := verifyRecoveryTagFromEnv(t.Context(), dir)
			if tc.sha == tagSHA {
				if err != nil {
					t.Fatal(err)
				}
				if got := string(packageBytes(t, out)); got != "resolved_sha="+tagSHA+"\nhas_helm=false\n" {
					t.Fatalf("unexpected recovery outputs: %q", got)
				}
				return
			}
			want := "gh workflow run release.yml --ref " + chartTag + " -f tag=" + chartTag
			if !errors.Is(err, errReleaseSHAMismatch) || !strings.Contains(err.Error(), want) {
				t.Fatalf("expected SHA mismatch with dispatch instructions, got %v", err)
			}
			if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected no recovery outputs, got %v", err)
			}
		})
	}
}

func TestVerifyRecoveryTagHelmOutput(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	gitExecInDir(t, dir, "init", "-b", "main")
	gitExecInDir(t, dir, "commit", "--allow-empty", "-m", "chore: pre-Helm release")
	gitExecInDir(t, dir, "tag", "v2.2.1")
	packageFixture(t, filepath.Join(dir, helmChart, "Chart.yaml"), []byte("name: georoute\n"))
	gitExecInDir(t, dir, "add", helmChart)
	gitExecInDir(t, dir, "commit", "-m", "feat: add Helm chart")
	gitExecInDir(t, dir, "tag", "v2.3.0-rc.1")

	for _, tc := range []struct{ tag, want string }{{"v2.2.1", "false"}, {"v2.3.0-rc.1", "true"}} {
		t.Run(tc.tag, func(t *testing.T) {
			t.Parallel()
			out := filepath.Join(t.TempDir(), "output")
			err := verifyRecoveryTag(t.Context(), recoveryCheckOpts{
				repoDir: dir, tag: tc.tag, mainRef: "refs/heads/main", githubOutput: out,
			})
			if err != nil {
				t.Fatal(err)
			}
			sha := gitExecInDir(t, dir, "rev-parse", tc.tag)
			want := "resolved_sha=" + sha + "\nhas_helm=" + tc.want + "\n"
			if got := string(packageBytes(t, out)); got != want {
				t.Fatalf("GITHUB_OUTPUT = %q, want %q", got, want)
			}
		})
	}
	if _, err := recoveryHasHelm(t.Context(), dir, strings.Repeat("0", shaHexLen)); err == nil {
		t.Fatal("treated an unreadable commit as a release without Helm")
	}
}

func TestVerifyRecoveryAndSemverEdgeGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	gitExecInDir(t, dir, "init", "-b", "main")
	gitExecInDir(t, dir, "commit", "--allow-empty", "-m", "chore: v2.1.0")
	sha210 := gitExecInDir(t, dir, "rev-parse", "HEAD")
	gitExecInDir(t, dir, "tag", "v2.1.0", sha210)
	gitExecInDir(t, dir, "commit", "--allow-empty", "-m", "chore: v2.2.0")
	sha220 := gitExecInDir(t, dir, "rev-parse", "HEAD")
	gitExecInDir(t, dir, "tag", "v2.2.0", sha220)

	gitExecInDir(t, dir, "checkout", "-b", "side/branch", sha210)
	gitExecInDir(t, dir, "commit", "--allow-empty", "-m", "feat: side")
	sideSHA := gitExecInDir(t, dir, "rev-parse", "HEAD")
	gitExecInDir(t, dir, "tag", "v2.3.0", sideSHA)
	gitExecInDir(t, dir, "checkout", "main")

	if err := verifyReleaseTag(ctx, dir, "v2.2.0", sha220); err != nil {
		t.Fatalf("verifyReleaseTag matching SHA failed: %v", err)
	}
	if err := verifyReleaseTag(ctx, dir, "v2.2.0", sha210); !errors.Is(err, errReleaseSHAMismatch) {
		t.Fatalf("expected errReleaseSHAMismatch, got %v", err)
	}
	if err := verifyReleaseTag(ctx, dir, "v2.2.0-01", sha220); !errors.Is(err, errInvalidReleaseTag) {
		t.Fatalf("expected SemVer §9 leading-zero prerelease v2.2.0-01 to fail, got %v", err)
	}

	if err := verifyRecoveryTag(ctx, recoveryCheckOpts{
		repoDir: dir,
		tag:     "v2.1.0",
		mainRef: "refs/heads/main",
	}); !errors.Is(err, errOlderStableRecovery) {
		t.Fatalf("expected errOlderStableRecovery, got %v", err)
	}

	if err := verifyRecoveryTag(ctx, recoveryCheckOpts{
		repoDir: dir,
		tag:     "v2.3.0",
		mainRef: "refs/heads/main",
	}); !errors.Is(err, errTagNotOnMain) {
		t.Fatalf("expected errTagNotOnMain, got %v", err)
	}

	if err := verifyRecoveryTag(ctx, recoveryCheckOpts{
		repoDir:            dir,
		tag:                "v2.2.0",
		mainRef:            "refs/heads/main",
		requireExpectedSHA: true,
	}); !errors.Is(err, errMissingExpectedSHA) {
		t.Fatalf("expected errMissingExpectedSHA, got %v", err)
	}
}

func TestPublishVerifiedReleaseResumesMissingReleaseOnExistingTag(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	gitExecInDir(t, dir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, manifestFilePath), []byte("{\".\": \"2.1.0\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, changelogFilePath), []byte("# Changelog\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitExecInDir(t, dir, "add", manifestFilePath, changelogFilePath)
	gitExecInDir(t, dir, "commit", "-m", "chore: 2.1.0")
	if err := os.WriteFile(filepath.Join(dir, manifestFilePath), []byte("{\".\": \"2.2.0\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, changelogFilePath), []byte("# Changelog\n\n## [2.2.0]\n\n* fix\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitExecInDir(t, dir, "add", manifestFilePath, changelogFilePath)
	gitExecInDir(t, dir, "commit", "-m", "chore(main): release 2.2.0")
	shaA := gitExecInDir(t, dir, "rev-parse", "HEAD")

	// Simulate partial crash: tag v2.2.0 already exists at shaA, but GitHub Release is 404!
	// Rerun MUST NOT mark PR tagged prematurely — it MUST create the missing Release first, then transition labels.
	var createdRelease, transitionedLabels atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/ioplane/georoute/git/ref/tags/v2.2.0":
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `{"object":{"sha":%q}}`, shaA)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/ioplane/georoute/releases/tags/v2.2.0":
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/ioplane/georoute/releases":
			createdRelease.Store(true)
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/ioplane/georoute/issues":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[{"number":44,"pull_request":{"url":"x"}}]`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/ioplane/georoute/pulls/44":
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `{"merged":true,"merge_commit_sha":%q}`, shaA)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/ioplane/georoute/issues/44/labels":
			if !createdRelease.Load() {
				t.Error("label transition happened BEFORE missing GitHub Release was created")
			}
			transitionedLabels.Store(true)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/repos/ioplane/georoute/issues/44/labels/"):
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	outPath := filepath.Join(t.TempDir(), "out.txt")
	if err := publishVerifiedRelease(ctx, publishReleaseOpts{
		repoDir:         dir,
		verifiedMainSHA: shaA,
		githubOutput:    outPath,
		githubRepo:      "ioplane/georoute",
		githubToken:     "tok",
		githubAPIBase:   srv.URL,
	}); err != nil {
		t.Fatalf("publishVerifiedRelease crash-resume failed: %v", err)
	}
	outBytes, _ := os.ReadFile(outPath)
	if !createdRelease.Load() || !transitionedLabels.Load() ||
		!strings.Contains(string(outBytes), "release_created=true") {
		t.Fatalf("expected missing release created + labels transitioned + release_created=true, got %q", string(outBytes))
	}
}

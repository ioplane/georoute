package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
)

const (
	manifestFilePath         = ".release-please-manifest.json"
	changelogFilePath        = "CHANGELOG.md"
	rootManifestKey          = "."
	autoreleasePendingLabel  = "autorelease: pending"
	autoreleaseTaggedLabel   = "autorelease: tagged"
)

var errPublishRelease = errors.New("publish verified release failed")

type publishReleaseOpts struct {
	repoDir         string
	verifiedMainSHA string
	githubOutput    string
	githubRepo      string
	githubToken     string
	githubAPIBase   string
}

func publishVerifiedReleaseFromEnv(ctx context.Context, repoDir string) error {
	apiBase := strings.TrimSpace(os.Getenv("GITHUB_API_URL"))
	if apiBase == "" {
		apiBase = defaultGitHubAPI
	}

	return publishVerifiedRelease(ctx, publishReleaseOpts{
		repoDir:         repoDir,
		verifiedMainSHA: os.Getenv("VERIFIED_MAIN_SHA"),
		githubOutput:    os.Getenv("GITHUB_OUTPUT"),
		githubRepo:      strings.TrimSpace(os.Getenv("GITHUB_REPOSITORY")),
		githubToken:     os.Getenv("GITHUB_TOKEN"),
		githubAPIBase:   apiBase,
	})
}

func publishVerifiedRelease(ctx context.Context, opts publishReleaseOpts) error {
	sha := strings.ToLower(strings.TrimSpace(opts.verifiedMainSHA))
	if !isFullHex40(sha) {
		return fmt.Errorf("%w: invalid VERIFIED_MAIN_SHA %q", errReleaseSHAMismatch, opts.verifiedMainSHA)
	}
	version, changed, err := detectManifestReleaseBump(ctx, opts.repoDir, sha)
	if err != nil {
		return err
	}
	if !changed {
		return writeReleaseOutputs(opts.githubOutput, false, "")
	}
	parsedTag, err := parseSemverTag("v" + version)
	if err != nil {
		return err
	}
	notes, err := extractChangelogSection(ctx, opts.repoDir, sha, version)
	if err != nil {
		return err
	}
	created, err := createGitHubTagAndRelease(ctx, opts, parsedTag, sha, notes)
	if err != nil {
		return err
	}

	return writeReleaseOutputs(opts.githubOutput, created, parsedTag.raw)
}

func detectManifestReleaseBump(ctx context.Context, repoDir, sha string) (string, bool, error) {
	curVer, err := readManifestRootVersionAt(ctx, repoDir, sha)
	if err != nil {
		return "", false, err
	}
	parentSHA, parentErr := gitResolveCommit(ctx, repoDir, sha+"^1")
	if parentErr != nil {
		return "", false, nil //nolint:nilerr // initial root commit has no parent to compare against
	}
	prevVer, prevErr := readManifestRootVersionAt(ctx, repoDir, parentSHA)
	if prevErr != nil || prevVer == curVer {
		return curVer, false, nil //nolint:nilerr // unchanged or newly bootstrapped manifest is not a release PR merge
	}

	return curVer, true, nil
}

func readManifestRootVersionAt(ctx context.Context, repoDir, rev string) (string, error) {
	raw, err := gitStdout(ctx, repoDir, "show", rev+":"+manifestFilePath)
	if err != nil {
		return "", fmt.Errorf("read %s at %s: %w", manifestFilePath, rev, err)
	}
	var manifest map[string]string
	if err := json.Unmarshal([]byte(raw), &manifest); err != nil {
		return "", fmt.Errorf("decode %s at %s: %w", manifestFilePath, rev, err)
	}
	ver := strings.TrimSpace(manifest[rootManifestKey])
	if ver == "" {
		return "", fmt.Errorf("%w: missing %q in %s at %s", errPublishRelease, rootManifestKey, manifestFilePath, rev)
	}

	return ver, nil
}

func extractChangelogSection(ctx context.Context, repoDir, rev, version string) (string, error) {
	raw, err := gitStdout(ctx, repoDir, "show", rev+":"+changelogFilePath)
	if err != nil {
		return "", fmt.Errorf("read %s at %s: %w", changelogFilePath, rev, err)
	}
	var (
		lines     []string
		inSection bool
	)
	prefixA := "## [" + version + "]"
	prefixB := "## " + version
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if !inSection {
			if strings.HasPrefix(trimmed, prefixA) || strings.HasPrefix(trimmed, prefixB) {
				inSection = true
				lines = append(lines, line)
			}

			continue
		}
		if strings.HasPrefix(trimmed, "## ") {
			break
		}
		lines = append(lines, line)
	}
	body := strings.TrimSpace(strings.Join(lines, "\n"))
	if body == "" {
		return "Release v" + version, nil
	}

	return body, nil
}

func createGitHubTagAndRelease(
	ctx context.Context,
	opts publishReleaseOpts,
	tag semverTag,
	sha, notes string,
) (bool, error) {
	owner, repo, ok := strings.Cut(strings.TrimSpace(opts.githubRepo), "/")
	if !ok || owner == "" || repo == "" {
		return false, fmt.Errorf("%w: malformed GITHUB_REPOSITORY %q", errPublishRelease, opts.githubRepo)
	}
	baseURL := strings.TrimRight(opts.githubAPIBase, "/") +
		"/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo)

	tagExists, releaseExists, err := checkExistingGitHubTagAndRelease(ctx, baseURL, opts.githubToken, tag.raw, sha)
	if err != nil {
		return false, err
	}
	if tagExists && releaseExists {
		if err := markMergedReleasePRsTagged(ctx, baseURL, opts.githubToken, sha); err != nil {
			return false, err
		}

		return false, nil
	}

	if !tagExists {
		refPayload := map[string]string{
			"ref": "refs/tags/" + tag.raw,
			"sha": sha,
		}
		if err := postGitHubJSON(ctx, http.MethodPost, baseURL+"/git/refs", opts.githubToken, refPayload); err != nil {
			return false, fmt.Errorf("%w: create tag %s at %s: %w", errPublishRelease, tag.raw, sha, err)
		}
	}

	relPayload := map[string]any{
		"tag_name":         tag.raw,
		"target_commitish": sha,
		"name":             tag.raw,
		"body":             notes,
		"draft":            false,
		"prerelease":       tag.prerelease != "",
	}
	if err := postGitHubJSON(ctx, http.MethodPost, baseURL+"/releases", opts.githubToken, relPayload); err != nil {
		if !tagExists {
			rollbackTagRef(ctx, baseURL, opts.githubToken, tag.raw)
		}

		return false, fmt.Errorf("%w: create GitHub Release %s at %s: %w", errPublishRelease, tag.raw, sha, err)
	}
	if err := markMergedReleasePRsTagged(ctx, baseURL, opts.githubToken, sha); err != nil {
		return false, err
	}

	return true, nil
}

func markMergedReleasePRsTagged(ctx context.Context, baseURL, token, sha string) error {
	nextURL := baseURL + "/issues?state=closed&labels=" + url.QueryEscape(autoreleasePendingLabel) + "&per_page=100"
	for page := 0; nextURL != ""; page++ {
		if page >= maxGitHubPages {
			return fmt.Errorf("%w: exceeded %d GitHub pagination pages", errPublishRelease, maxGitHubPages)
		}
		var err error
		nextURL, err = transitionPendingAutoreleasePage(ctx, baseURL, nextURL, token, sha)
		if err != nil {
			return err
		}
	}

	return nil
}

func transitionPendingAutoreleasePage(
	ctx context.Context,
	baseURL, pageURL, token, sha string,
) (string, error) {
	body, status, linkHdrs, err := getGitHubJSONWithLinks(ctx, pageURL, token)
	if err != nil {
		return "", fmt.Errorf("list pending release PRs: %w", err)
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("%w: list pending release PRs HTTP %d", errPublishRelease, status)
	}
	var issues []githubPendingIssue
	if err := json.Unmarshal(body, &issues); err != nil {
		return "", fmt.Errorf("decode pending release PRs: %w", err)
	}
	for _, iss := range issues {
		if iss.PullRequest == nil || iss.Number <= 0 {
			continue
		}
		if err := transitionSingleReleasePRLabel(ctx, baseURL, token, sha, iss.Number); err != nil {
			return "", err
		}
	}

	return parseNextLinkHeaders(pageURL, linkHdrs)
}

func transitionSingleReleasePRLabel(ctx context.Context, baseURL, token, sha string, prNum int) error {
	prBody, prStatus, err := getGitHubJSON(ctx, fmt.Sprintf("%s/pulls/%d", baseURL, prNum), token)
	if err != nil {
		return fmt.Errorf("fetch release pull #%d: %w", prNum, err)
	}
	if prStatus != http.StatusOK {
		return fmt.Errorf("%w: fetch release pull #%d HTTP %d", errPublishRelease, prNum, prStatus)
	}
	var pr githubPullDetail
	if err := json.Unmarshal(prBody, &pr); err != nil {
		return fmt.Errorf("decode release pull #%d: %w", prNum, err)
	}
	if !pr.Merged || strings.ToLower(pr.MergeCommitSHA) != sha {
		return nil
	}
	addURL := fmt.Sprintf("%s/issues/%d/labels", baseURL, prNum)
	addPayload := map[string][]string{"labels": {autoreleaseTaggedLabel}}
	if err := postGitHubJSON(ctx, http.MethodPost, addURL, token, addPayload); err != nil {
		return fmt.Errorf("%w: add %q on PR #%d: %w", errPublishRelease, autoreleaseTaggedLabel, prNum, err)
	}
	delURL := fmt.Sprintf("%s/issues/%d/labels/%s", baseURL, prNum, url.PathEscape(autoreleasePendingLabel))
	if err := deleteGitHubLabel(ctx, delURL, token); err != nil {
		return fmt.Errorf("%w: remove %q on PR #%d: %w", errPublishRelease, autoreleasePendingLabel, prNum, err)
	}

	return nil
}

func deleteGitHubLabel(ctx context.Context, endpoint, token string) error {
	reqCtx, cancel := context.WithTimeout(ctx, githubAPITimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return fmt.Errorf("build label DELETE request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if tok := strings.TrimSpace(token); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := newNoRedirectGitHubClient().Do(req)
	if err != nil {
		return fmt.Errorf("execute label DELETE request: %w", err)
	}
	defer closeQuietly(resp.Body)
	if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, maxGitHubRespBytes)); err != nil {
		return fmt.Errorf("drain label DELETE response: %w", err)
	}
	ok2xx := resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices
	if resp.StatusCode == http.StatusNotFound || ok2xx {
		return nil
	}

	return fmt.Errorf("%w: DELETE %s returned HTTP %d", errPublishRelease, endpoint, resp.StatusCode)
}

func checkExistingGitHubTagAndRelease(
	ctx context.Context,
	baseURL, token, tagName, expectedSHA string,
) (bool, bool, error) {
	refBody, refStatus, err := getGitHubJSON(ctx, baseURL+"/git/ref/tags/"+url.PathEscape(tagName), token)
	if err != nil {
		return false, false, fmt.Errorf("check existing tag %s: %w", tagName, err)
	}
	if refStatus == http.StatusNotFound {
		return false, false, nil
	}
	if refStatus != http.StatusOK {
		return false, false, fmt.Errorf("%w: unexpected tag lookup HTTP %d for %s", errPublishRelease, refStatus, tagName)
	}
	var refObj struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := json.Unmarshal(refBody, &refObj); err != nil {
		return false, false, fmt.Errorf("decode tag ref %s: %w", tagName, err)
	}
	gotSHA := strings.ToLower(strings.TrimSpace(refObj.Object.SHA))
	if gotSHA != expectedSHA {
		return false, false, fmt.Errorf("%w: existing tag %s points to %s, want %s",
			errReleaseSHAMismatch, tagName, gotSHA, expectedSHA)
	}

	relBody, relStatus, relErr := getGitHubJSON(ctx, baseURL+"/releases/tags/"+url.PathEscape(tagName), token)
	if relErr != nil {
		return true, false, fmt.Errorf("check existing GitHub Release %s: %w", tagName, relErr)
	}
	if relStatus == http.StatusNotFound {
		return true, false, nil
	}
	if relStatus != http.StatusOK {
		return true, false, fmt.Errorf("%w: unexpected release lookup HTTP %d for %s",
			errPublishRelease, relStatus, tagName)
	}
	var rel githubReleaseSummary
	if err := json.Unmarshal(relBody, &rel); err != nil {
		return true, false, fmt.Errorf("decode existing GitHub Release %s: %w", tagName, err)
	}
	if rel.Draft == nil || *rel.Draft || rel.TagName != tagName {
		return true, false, fmt.Errorf("%w: existing release for %s is unconfirmed or draft",
			errReleaseNotConfirmed, tagName)
	}

	return true, true, nil
}

func postGitHubJSON(ctx context.Context, method, endpoint, token string, payload any) error {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode GitHub payload: %w", err)
	}
	reqCtx, cancel := context.WithTimeout(ctx, githubAPITimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, method, endpoint, bytes.NewReader(encoded))
	if err != nil {
		return fmt.Errorf("build GitHub %s request: %w", method, err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	if tok := strings.TrimSpace(token); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := newNoRedirectGitHubClient().Do(req)
	if err != nil {
		return fmt.Errorf("execute GitHub %s request: %w", method, err)
	}
	defer closeQuietly(resp.Body)

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubRespBytes))
	if err != nil {
		return fmt.Errorf("read GitHub %s response: %w", method, err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("%w: GitHub %s %s returned HTTP %d (%s)",
			errPublishRelease, method, endpoint, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	return nil
}

func rollbackTagRef(ctx context.Context, baseURL, token, tagName string) {
	delURL := baseURL + "/git/refs/tags/" + url.PathEscape(tagName)
	if err := postGitHubJSON(ctx, http.MethodDelete, delURL, token, nil); err != nil {
		return // fail-silent-ok: best-effort orphan tag rollback after failed release creation
	}
}

func writeReleaseOutputs(githubOutput string, created bool, tagName string) error {
	if strings.TrimSpace(githubOutput) == "" {
		return nil
	}
	val := "false"
	if created {
		val = "true"
	}
	if err := appendGitHubOutput(githubOutput, "release_created", val); err != nil {
		return err
	}
	if created && tagName != "" {
		return appendGitHubOutput(githubOutput, "tag_name", tagName)
	}

	return nil
}

package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	defaultLinearAnchor = "e2292a4267899017e2678b91e155d821f3022522"
	defaultMainRef      = "refs/remotes/origin/main"
	defaultRemoteName   = "origin"
	defaultRemoteBranch = "refs/heads/main"
	defaultGitHubAPI    = "https://api.github.com"
	githubAPITimeout    = 15 * time.Second
	maxGitHubRespBytes  = 1 << 20
	maxGitHubPages      = 50
	semverGroups        = 5
	shaHexLen           = 40
)

var (
	errStalePendingRelease = errors.New("unreleased release-please commit is behind HEAD")
	errInvalidReleaseTag   = errors.New("invalid semantic version release tag")
	errReleaseSHAMismatch  = errors.New("release tag SHA does not match verified commit")
	errMissingExpectedSHA  = errors.New("expected commit SHA is required before recovery publish")
	errTagNotOnMain        = errors.New("recovery tag commit is not in main branch history")
	errOlderStableRecovery = errors.New("recovering an older stable tag would roll back latest")
	errReleaseNotConfirmed = errors.New("confirmed non-draft GitHub Release does not exist for tag")
	errGitHubRedirect      = errors.New("unexpected HTTP redirect from GitHub API")

	semverTagRe = regexp.MustCompile(
		`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`,
	)
	releaseSubjectRe = regexp.MustCompile(`^chore(?:\([a-zA-Z0-9_.-]+\))?: release\s+v?[0-9]+\.[0-9]+\.[0-9]+`)
)

type semverTag struct {
	raw        string
	prerelease string
	major      uint64
	minor      uint64
	patch      uint64
}

func parseSemverTag(raw string) (semverTag, error) {
	trimmed := strings.TrimSpace(raw)
	m := semverTagRe.FindStringSubmatch(trimmed)
	if len(m) != semverGroups {
		return semverTag{}, fmt.Errorf("%w: %q", errInvalidReleaseTag, raw)
	}
	maj, err := strconv.ParseUint(m[1], decimalBase, int64BitSize)
	if err != nil {
		return semverTag{}, fmt.Errorf("%w: major in %q: %w", errInvalidReleaseTag, raw, err)
	}
	minVer, err := strconv.ParseUint(m[2], decimalBase, int64BitSize)
	if err != nil {
		return semverTag{}, fmt.Errorf("%w: minor in %q: %w", errInvalidReleaseTag, raw, err)
	}
	pat, err := strconv.ParseUint(m[3], decimalBase, int64BitSize)
	if err != nil {
		return semverTag{}, fmt.Errorf("%w: patch in %q: %w", errInvalidReleaseTag, raw, err)
	}
	if err := validateSemverPrerelease(m[4], raw); err != nil {
		return semverTag{}, err
	}

	return semverTag{
		raw:        trimmed,
		major:      maj,
		minor:      minVer,
		patch:      pat,
		prerelease: m[4],
	}, nil
}

func validateSemverPrerelease(pre, raw string) error {
	if pre == "" {
		return nil
	}
	for ident := range strings.SplitSeq(pre, ".") {
		if ident == "" {
			return fmt.Errorf("%w: empty prerelease identifier in %q", errInvalidReleaseTag, raw)
		}
		allDigits := true
		for i := range len(ident) {
			if ident[i] < '0' || ident[i] > '9' {
				allDigits = false

				break
			}
		}
		if allDigits && len(ident) > 1 && ident[0] == '0' {
			return fmt.Errorf("%w: leading zero in numeric prerelease %q", errInvalidReleaseTag, raw)
		}
	}

	return nil
}

func compareCoreSemver(a, b semverTag) int {
	if c := cmp.Compare(a.major, b.major); c != 0 {
		return c
	}
	if c := cmp.Compare(a.minor, b.minor); c != 0 {
		return c
	}

	return cmp.Compare(a.patch, b.patch)
}

type pendingReleaseOpts struct {
	repoDir       string
	githubRepo    string
	githubToken   string
	githubAPIBase string
}

func verifyPendingReleaseHeadFromEnv(ctx context.Context, repoDir string) error {
	apiBase := strings.TrimSpace(os.Getenv("GITHUB_API_URL"))
	if apiBase == "" {
		apiBase = defaultGitHubAPI
	}

	return verifyPendingReleaseHeadWithOpts(ctx, pendingReleaseOpts{
		repoDir:       repoDir,
		githubRepo:    strings.TrimSpace(os.Getenv("GITHUB_REPOSITORY")),
		githubToken:   os.Getenv("GITHUB_TOKEN"),
		githubAPIBase: apiBase,
	})
}

func verifyPendingReleaseHead(ctx context.Context, repoDir string) error {
	return verifyPendingReleaseHeadWithOpts(ctx, pendingReleaseOpts{repoDir: repoDir})
}

func verifyPendingReleaseHeadWithOpts(ctx context.Context, opts pendingReleaseOpts) error {
	headSHA, err := gitResolveCommit(ctx, opts.repoDir, "HEAD")
	if err != nil {
		return fmt.Errorf("resolve HEAD: %w", err)
	}
	baseSHA, err := findLatestAncestorReleaseBase(ctx, opts.repoDir, headSHA)
	if err != nil {
		return err
	}
	if baseSHA != headSHA {
		if err := checkLogForStalePendingRelease(ctx, opts.repoDir, baseSHA, headSHA); err != nil {
			return err
		}
	}
	if opts.githubRepo != "" {
		return checkGitHubPendingAutoreleasePRs(ctx, opts, headSHA)
	}

	return nil
}

func checkLogForStalePendingRelease(ctx context.Context, repoDir, baseSHA, headSHA string) error {
	logOut, err := gitStdout(ctx, repoDir, "log", baseSHA+".."+headSHA, "--format=%H\t%s")
	if err != nil {
		return fmt.Errorf("git log pending release range: %w", err)
	}
	for line := range strings.SplitSeq(strings.TrimSpace(logOut), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		sha, subject, ok := strings.Cut(trimmed, "\t")
		if !ok {
			continue
		}
		if releaseSubjectRe.MatchString(strings.TrimSpace(subject)) && sha != headSHA {
			return fmt.Errorf(
				"%w: %s (%s) precedes HEAD %s",
				errStalePendingRelease,
				sha,
				strings.TrimSpace(subject),
				headSHA,
			)
		}
	}

	return nil
}

type githubPendingIssue struct {
	PullRequest *struct {
		URL string `json:"url"`
	} `json:"pull_request"`
	Number int `json:"number"`
}

type githubPullDetail struct {
	MergeCommitSHA string `json:"merge_commit_sha"`
	Merged         bool   `json:"merged"`
}

func checkGitHubPendingAutoreleasePRs(ctx context.Context, opts pendingReleaseOpts, headSHA string) error {
	owner, repo, ok := strings.Cut(strings.TrimSpace(opts.githubRepo), "/")
	if !ok || owner == "" || repo == "" {
		return fmt.Errorf("%w: malformed GITHUB_REPOSITORY %q", errStalePendingRelease, opts.githubRepo)
	}
	baseURL := strings.TrimRight(opts.githubAPIBase, "/") +
		"/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo)
	nextURL := baseURL + "/issues?state=closed&labels=" + url.QueryEscape("autorelease: pending") + "&per_page=100"

	for page := 0; nextURL != ""; page++ {
		if page >= maxGitHubPages {
			return fmt.Errorf("%w: exceeded %d GitHub pagination pages", errStalePendingRelease, maxGitHubPages)
		}
		var err error
		nextURL, err = checkPendingAutoreleasePage(ctx, baseURL, nextURL, opts.githubToken, headSHA)
		if err != nil {
			return err
		}
	}

	return nil
}

func checkPendingAutoreleasePage(
	ctx context.Context,
	baseURL, pageURL, token, headSHA string,
) (string, error) {
	body, status, linkHdrs, err := getGitHubJSONWithLinks(ctx, pageURL, token)
	if err != nil {
		return "", fmt.Errorf("query pending autorelease issues: %w", err)
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("%w: GitHub issues HTTP %d", errStalePendingRelease, status)
	}
	var issues []githubPendingIssue
	if err := json.Unmarshal(body, &issues); err != nil {
		return "", fmt.Errorf("decode pending autorelease issues: %w", err)
	}
	for _, iss := range issues {
		if iss.PullRequest == nil || iss.Number <= 0 {
			continue
		}
		if err := verifySinglePendingPull(ctx, baseURL, token, headSHA, iss.Number); err != nil {
			return "", err
		}
	}

	return parseNextLinkHeaders(pageURL, linkHdrs)
}

func parseNextLinkHeaders(basePageURL string, headers []string) (string, error) {
	baseParsed, err := url.Parse(basePageURL)
	if err != nil {
		return "", fmt.Errorf("parse page URL %q: %w", basePageURL, err)
	}
	for _, hdr := range headers {
		next, found, parseErr := parseNextLinkValue(baseParsed, hdr)
		if parseErr != nil {
			return "", parseErr
		}
		if found {
			return next, nil
		}
	}

	return "", nil
}

func parseNextLinkValue(baseURL *url.URL, linkHeader string) (string, bool, error) {
	rem := linkHeader
	for rem != "" {
		rem = strings.TrimLeft(rem, " \t,")
		if !strings.HasPrefix(rem, "<") {
			break
		}
		endURI := strings.IndexByte(rem, '>')
		if endURI < 1 {
			break
		}
		targetURI := strings.TrimSpace(rem[1:endURI])
		rem = rem[endURI+1:]

		nextComma := indexUnquotedByte(rem, ',')
		var paramsPart string
		if nextComma >= 0 {
			paramsPart = rem[:nextComma]
			rem = rem[nextComma+1:]
		} else {
			paramsPart = rem
			rem = ""
		}
		if !linkParamsMatchContextNext(baseURL, paramsPart) {
			continue
		}
		refParsed, err := url.Parse(targetURI)
		if err != nil {
			return "", false, fmt.Errorf("parse Link target URI %q: %w", targetURI, err)
		}
		resolved := baseURL.ResolveReference(refParsed)
		if !strings.EqualFold(resolved.Scheme, baseURL.Scheme) || !strings.EqualFold(resolved.Host, baseURL.Host) {
			return "", false, fmt.Errorf("%w: cross-origin pagination Link %q", errStalePendingRelease, resolved.String())
		}

		return resolved.String(), true, nil
	}

	return "", false, nil
}

func indexUnquotedByte(s string, target byte) int {
	inQuotes := false
	escaped := false
	for i := range len(s) {
		ch := s[i]
		if escaped {
			escaped = false

			continue
		}
		if ch == '\\' && inQuotes {
			escaped = true

			continue
		}
		if ch == '"' {
			inQuotes = !inQuotes

			continue
		}
		if !inQuotes && ch == target {
			return i
		}
	}

	return -1
}

func linkParamsMatchContextNext(baseURL *url.URL, paramsPart string) bool {
	var (
		seenRel bool
		isNext  bool
	)
	rem := paramsPart
	for rem != "" {
		nextSemi := indexUnquotedByte(rem, ';')
		var token string
		if nextSemi >= 0 {
			token = rem[:nextSemi]
			rem = rem[nextSemi+1:]
		} else {
			token = rem
			rem = ""
		}
		key, val, ok := parseLinkParam(token)
		if !ok {
			continue
		}
		switch {
		case strings.EqualFold(key, "rel"):
			// RFC 8288 §3.3: only the first "rel" parameter is honored; later ones MUST be ignored.
			if seenRel {
				continue
			}
			seenRel = true
			isNext = slices.ContainsFunc(strings.Fields(val), func(rel string) bool {
				return strings.EqualFold(rel, "next")
			})
		case strings.EqualFold(key, "anchor"):
			// RFC 8288 §3.2: skip link when anchor overrides the context IRI to another resource.
			anchorRef, err := url.Parse(val)
			if err != nil || baseURL.ResolveReference(anchorRef).String() != baseURL.String() {
				return false
			}
		}
	}

	return isNext
}

func parseLinkParam(token string) (string, string, bool) {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return "", "", false
	}
	key, val, ok := strings.Cut(trimmed, "=")
	if !ok {
		return "", "", false
	}
	val = strings.TrimSpace(val)
	if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
		var unescaped strings.Builder
		inner := val[1 : len(val)-1]
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) {
				i++
			}
			unescaped.WriteByte(inner[i])
		}
		val = unescaped.String()
	}

	return strings.TrimSpace(key), val, true
}

func verifySinglePendingPull(ctx context.Context, baseURL, token, headSHA string, prNum int) error {
	prURL := fmt.Sprintf("%s/pulls/%d", baseURL, prNum)
	prBody, prStatus, prErr := getGitHubJSON(ctx, prURL, token)
	if prErr != nil {
		return fmt.Errorf("%w: fetch pull #%d: %w", errStalePendingRelease, prNum, prErr)
	}
	if prStatus != http.StatusOK {
		return fmt.Errorf("%w: fetch pull #%d HTTP %d", errStalePendingRelease, prNum, prStatus)
	}
	var pr githubPullDetail
	if err := json.Unmarshal(prBody, &pr); err != nil {
		return fmt.Errorf("decode pull #%d: %w", prNum, err)
	}
	if !pr.Merged {
		return nil
	}
	mergedSHA := strings.ToLower(pr.MergeCommitSHA)
	if !isFullHex40(mergedSHA) {
		return fmt.Errorf("%w: merged autorelease PR #%d has invalid merge_commit_sha %q",
			errStalePendingRelease, prNum, pr.MergeCommitSHA)
	}
	if mergedSHA != headSHA {
		return fmt.Errorf("%w: merged autorelease PR #%d (%s) != HEAD (%s)",
			errStalePendingRelease, prNum, mergedSHA, headSHA)
	}

	return nil
}

func verifyMainTipFromEnv(ctx context.Context, repoDir string) error {
	remote := strings.TrimSpace(os.Getenv("MAIN_REMOTE_NAME"))
	if remote == "" {
		remote = defaultRemoteName
	}
	branchRef := strings.TrimSpace(os.Getenv("MAIN_REMOTE_REF"))
	if branchRef == "" {
		branchRef = defaultRemoteBranch
	}

	return verifyRemoteMainTip(
		ctx,
		repoDir,
		remote,
		branchRef,
		os.Getenv("VERIFIED_MAIN_SHA"),
		os.Getenv("GITHUB_OUTPUT"),
	)
}

func verifyRemoteMainTip(
	ctx context.Context,
	repoDir, remoteName, remoteBranchRef, verifiedMainSHA, githubOutput string,
) error {
	wantSHA := strings.ToLower(strings.TrimSpace(verifiedMainSHA))
	if !isFullHex40(wantSHA) {
		return fmt.Errorf("%w: invalid VERIFIED_MAIN_SHA %q", errReleaseSHAMismatch, verifiedMainSHA)
	}
	tipSHA, err := gitResolveRemoteRef(ctx, repoDir, remoteName, remoteBranchRef)
	if err != nil {
		return fmt.Errorf("ls-remote %s %s: %w", remoteName, remoteBranchRef, err)
	}
	matches := "false"
	if tipSHA == wantSHA {
		matches = "true"
	}
	if strings.TrimSpace(githubOutput) != "" {
		return appendGitHubOutput(githubOutput, "current_tip", matches)
	}

	return nil
}

func gitResolveRemoteRef(ctx context.Context, repoDir, remoteName, remoteRef string) (string, error) {
	out, err := gitStdout(ctx, repoDir, "ls-remote", "--exit-code", remoteName, remoteRef)
	if err != nil {
		return "", err
	}
	firstLine, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
	sha, _, _ := strings.Cut(strings.TrimSpace(firstLine), "\t")
	sha = strings.ToLower(strings.TrimSpace(sha))
	if !isFullHex40(sha) {
		return "", fmt.Errorf("%w: unexpected ls-remote output %q", errReleaseSHAMismatch, out)
	}

	return sha, nil
}

func findLatestAncestorReleaseBase(ctx context.Context, repoDir, headSHA string) (string, error) {
	tagsOut, err := gitStdout(ctx, repoDir, "tag", "--merged", headSHA, "--list", "v*")
	if err != nil {
		return "", fmt.Errorf("list merged v* tags: %w", err)
	}
	var (
		bestTag semverTag
		hasBest bool
	)
	for rawTag := range strings.SplitSeq(tagsOut, "\n") {
		name := strings.TrimSpace(rawTag)
		if name == "" {
			continue
		}
		parsed, parseErr := parseSemverTag(name)
		if parseErr != nil || parsed.prerelease != "" {
			continue
		}
		if !hasBest || compareCoreSemver(parsed, bestTag) > 0 {
			bestTag = parsed
			hasBest = true
		}
	}
	if hasBest {
		return gitResolveCommit(ctx, repoDir, "refs/tags/"+bestTag.raw)
	}

	anchorSHA, err := gitResolveCommit(ctx, repoDir, defaultLinearAnchor)
	if err == nil && gitAncestor(ctx, repoDir, anchorSHA, headSHA) {
		return anchorSHA, nil
	}

	rootsOut, err := gitStdout(ctx, repoDir, "rev-list", "--max-parents=0", headSHA)
	if err != nil {
		return "", fmt.Errorf("resolve repository root commit: %w", err)
	}
	firstRoot, _, _ := strings.Cut(strings.TrimSpace(rootsOut), "\n")

	return strings.TrimSpace(firstRoot), nil
}

func verifyReleaseTagFromEnv(ctx context.Context, repoDir string) error {
	return verifyReleaseTag(
		ctx,
		repoDir,
		os.Getenv("EXPECTED_TAG"),
		os.Getenv("VERIFIED_MAIN_SHA"),
	)
}

func verifyReleaseTag(ctx context.Context, repoDir, expectedTag, verifiedMainSHA string) error {
	parsedTag, err := parseSemverTag(expectedTag)
	if err != nil {
		return err
	}
	wantSHA := strings.ToLower(strings.TrimSpace(verifiedMainSHA))
	if !isFullHex40(wantSHA) {
		return fmt.Errorf("%w: invalid VERIFIED_MAIN_SHA %q", errReleaseSHAMismatch, verifiedMainSHA)
	}
	headSHA, err := gitResolveCommit(ctx, repoDir, "HEAD")
	if err != nil {
		return fmt.Errorf("resolve HEAD: %w", err)
	}
	tagSHA, err := gitResolveCommit(ctx, repoDir, "refs/tags/"+parsedTag.raw)
	if err != nil {
		return fmt.Errorf("resolve tag %s: %w", parsedTag.raw, err)
	}
	if headSHA != wantSHA || tagSHA != wantSHA {
		return fmt.Errorf(
			"%w: HEAD=%s tag(%s)=%s verified=%s",
			errReleaseSHAMismatch,
			headSHA,
			parsedTag.raw,
			tagSHA,
			wantSHA,
		)
	}

	return nil
}

type recoveryCheckOpts struct {
	repoDir            string
	tag                string
	mainRef            string
	expectedSHA        string
	workflowSHA        string
	githubOutput       string
	githubRepo         string
	githubToken        string
	githubAPIBase      string
	requireRelease     bool
	requireExpectedSHA bool
	requireWorkflowSHA bool
}

func verifyRecoveryTagFromEnv(ctx context.Context, repoDir string) error {
	mainRef := strings.TrimSpace(os.Getenv("MAIN_BRANCH_REF"))
	if mainRef == "" {
		mainRef = defaultMainRef
	}
	apiBase := strings.TrimSpace(os.Getenv("GITHUB_API_URL"))
	if apiBase == "" {
		apiBase = defaultGitHubAPI
	}
	ghRepo := strings.TrimSpace(os.Getenv("GITHUB_REPOSITORY"))
	requireWorkflowSHA, err := strconv.ParseBool(cmp.Or(os.Getenv("REQUIRE_WORKFLOW_SHA_MATCH"), "false"))
	if err != nil {
		return fmt.Errorf("parse REQUIRE_WORKFLOW_SHA_MATCH: %w", err)
	}

	return verifyRecoveryTag(ctx, recoveryCheckOpts{
		repoDir:            repoDir,
		tag:                os.Getenv("RECOVERY_TAG"),
		mainRef:            mainRef,
		expectedSHA:        os.Getenv("EXPECTED_COMMIT_SHA"),
		workflowSHA:        os.Getenv("WORKFLOW_SHA"),
		githubOutput:       os.Getenv("GITHUB_OUTPUT"),
		githubRepo:         ghRepo,
		githubToken:        os.Getenv("GITHUB_TOKEN"),
		githubAPIBase:      apiBase,
		requireRelease:     ghRepo != "",
		requireExpectedSHA: strings.EqualFold(strings.TrimSpace(os.Getenv("REQUIRE_EXPECTED_SHA")), "true"),
		requireWorkflowSHA: requireWorkflowSHA,
	})
}

func verifyRecoveryTag(ctx context.Context, opts recoveryCheckOpts) error {
	parsedTag, err := parseSemverTag(opts.tag)
	if err != nil {
		return err
	}
	tagSHA, err := gitResolveCommit(ctx, opts.repoDir, "refs/tags/"+parsedTag.raw)
	if err != nil {
		return fmt.Errorf("resolve tag %s: %w", parsedTag.raw, err)
	}
	if opts.requireWorkflowSHA && opts.workflowSHA != tagSHA {
		return fmt.Errorf("%w: WORKFLOW_SHA=%q, tag %s resolves to %s. "+
			"To bind SLSA provenance to this commit, run gh workflow run release.yml --ref %s -f tag=%s",
			errReleaseSHAMismatch, opts.workflowSHA, parsedTag.raw, tagSHA, parsedTag.raw, parsedTag.raw)
	}
	mainSHA, err := gitResolveCommit(ctx, opts.repoDir, opts.mainRef)
	if err != nil {
		return fmt.Errorf("resolve main ref %s: %w", opts.mainRef, err)
	}
	if !gitAncestor(ctx, opts.repoDir, tagSHA, mainSHA) {
		return fmt.Errorf("%w: %s (%s) not in %s (%s)",
			errTagNotOnMain, parsedTag.raw, tagSHA, opts.mainRef, mainSHA)
	}
	if err := enforceNoLatestRollback(ctx, opts.repoDir, mainSHA, parsedTag); err != nil {
		return err
	}
	if err := checkExpectedRecoverySHA(opts.expectedSHA, opts.requireExpectedSHA, parsedTag.raw, tagSHA); err != nil {
		return err
	}
	if opts.requireRelease {
		if err := verifyGitHubReleaseExists(ctx, opts, parsedTag.raw); err != nil {
			return err
		}
	}
	if strings.TrimSpace(opts.githubOutput) != "" {
		hasHelm, err := recoveryHasHelm(ctx, opts.repoDir, tagSHA)
		if err != nil {
			return err
		}
		if err := appendGitHubOutput(opts.githubOutput, "resolved_sha", tagSHA); err != nil {
			return err
		}
		return appendGitHubOutput(opts.githubOutput, "has_helm", strconv.FormatBool(hasHelm))
	}

	return nil
}

func recoveryHasHelm(ctx context.Context, repoDir, sha string) (bool, error) {
	const chart = helmChart + "/Chart.yaml"
	_, err := gitStdout(ctx, repoDir, "cat-file", "-e", sha+":"+chart)
	if err == nil {
		return true, nil
	}
	// Only a missing tree entry permits recovery without Helm.
	entry, treeErr := gitStdout(ctx, repoDir, "ls-tree", "--name-only", sha, "--", chart)
	if treeErr != nil || entry != "" {
		return false, fmt.Errorf("inspect %s at %s: %w", chart, sha, errors.Join(err, treeErr))
	}
	return false, nil
}

func checkExpectedRecoverySHA(expectedRaw string, required bool, tagName, tagSHA string) error {
	trimmed := strings.ToLower(strings.TrimSpace(expectedRaw))
	if trimmed == "" {
		if required {
			return fmt.Errorf("%w: empty EXPECTED_COMMIT_SHA for %s", errMissingExpectedSHA, tagName)
		}

		return nil
	}
	if !isFullHex40(trimmed) || trimmed != tagSHA {
		return fmt.Errorf(
			"%w: tag %s resolved to %s, expected %q",
			errReleaseSHAMismatch,
			tagName,
			tagSHA,
			expectedRaw,
		)
	}

	return nil
}

func enforceNoLatestRollback(ctx context.Context, repoDir, mainSHA string, target semverTag) error {
	if target.prerelease != "" {
		return nil
	}
	tagsOut, err := gitStdout(ctx, repoDir, "tag", "--merged", mainSHA, "--list", "v*")
	if err != nil {
		return fmt.Errorf("list main v* tags: %w", err)
	}
	for rawTag := range strings.SplitSeq(tagsOut, "\n") {
		name := strings.TrimSpace(rawTag)
		if name == "" {
			continue
		}
		other, parseErr := parseSemverTag(name)
		if parseErr != nil || other.prerelease != "" {
			continue
		}
		if compareCoreSemver(other, target) > 0 {
			return fmt.Errorf(
				"%w: target %s is older than %s on main",
				errOlderStableRecovery,
				target.raw,
				other.raw,
			)
		}
	}

	return nil
}

type githubReleaseSummary struct {
	Draft   *bool  `json:"draft"`
	TagName string `json:"tag_name"`
}

func getGitHubJSON(ctx context.Context, endpoint, token string) ([]byte, int, error) {
	body, status, _, err := getGitHubJSONWithLinks(ctx, endpoint, token)

	return body, status, err
}

func newNoRedirectGitHubClient() *http.Client {
	return &http.Client{
		Timeout: githubAPITimeout,
		CheckRedirect: func(req *http.Request, _ []*http.Request) error {
			return fmt.Errorf("%w: %s", errGitHubRedirect, req.URL.Redacted())
		},
	}
}

func getGitHubJSONWithLinks(ctx context.Context, endpoint, token string) ([]byte, int, []string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, githubAPITimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, nil, fmt.Errorf("build GitHub API query: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if tok := strings.TrimSpace(token); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := newNoRedirectGitHubClient().Do(req)
	if err != nil {
		return nil, 0, nil, fmt.Errorf("execute GitHub API request: %w", err)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubRespBytes))
	if err = errors.Join(err, resp.Body.Close()); err != nil {
		return nil, 0, nil, fmt.Errorf("read GitHub API response: %w", err)
	}

	return body, resp.StatusCode, resp.Header.Values("Link"), nil
}

func verifyGitHubReleaseExists(ctx context.Context, opts recoveryCheckOpts, tagName string) error {
	owner, repo, ok := strings.Cut(strings.TrimSpace(opts.githubRepo), "/")
	if !ok || owner == "" || repo == "" {
		return fmt.Errorf("%w: malformed GITHUB_REPOSITORY %q", errReleaseNotConfirmed, opts.githubRepo)
	}
	endpoint := strings.TrimRight(opts.githubAPIBase, "/") +
		"/repos/" + url.PathEscape(owner) +
		"/" + url.PathEscape(repo) +
		"/releases/tags/" + url.PathEscape(tagName)

	body, status, err := getGitHubJSON(ctx, endpoint, opts.githubToken)
	if err != nil {
		return fmt.Errorf("query GitHub release %s: %w", tagName, err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("%w: HTTP %d for tag %s", errReleaseNotConfirmed, status, tagName)
	}

	var rel githubReleaseSummary
	if err := json.Unmarshal(body, &rel); err != nil {
		return fmt.Errorf("decode GitHub release JSON: %w", err)
	}
	if rel.Draft == nil || *rel.Draft || rel.TagName != tagName {
		return fmt.Errorf(
			"%w: tag=%q draft=%v (want tag=%q draft=false)",
			errReleaseNotConfirmed,
			rel.TagName,
			rel.Draft != nil && *rel.Draft,
			tagName,
		)
	}

	return nil
}

func appendGitHubOutput(path, key, value string) error {
	//nolint:gosec // G304,G703: GITHUB_OUTPUT file path is provided by the GitHub Actions runner.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, outputFileMode)
	if err != nil {
		return fmt.Errorf("open GITHUB_OUTPUT %s: %w", path, err)
	}
	if _, err := fmt.Fprintf(f, "%s=%s\n", key, value); err != nil {
		closeQuietly(f)

		return fmt.Errorf("write GITHUB_OUTPUT: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close GITHUB_OUTPUT: %w", err)
	}

	return nil
}

func isFullHex40(s string) bool {
	if len(s) != shaHexLen {
		return false
	}
	for i := range len(s) {
		ch := s[i]
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') {
			return false
		}
	}

	return true
}

func gitResolveCommit(ctx context.Context, repoDir, rev string) (string, error) {
	out, err := gitStdout(ctx, repoDir, "rev-parse", "--verify", "--quiet", rev+"^{commit}")
	if err != nil {
		return "", err
	}

	return strings.ToLower(strings.TrimSpace(out)), nil
}

func gitAncestor(ctx context.Context, repoDir, ancestor, descendant string) bool {
	cmd := exec.CommandContext(
		ctx,
		"git",
		"-c", "safe.directory=*",
		"-c", "core.fsmonitor=false",
		"merge-base", "--is-ancestor", ancestor, descendant,
	)
	cmd.Dir = repoDir

	return cmd.Run() == nil
}

func gitStdout(ctx context.Context, repoDir string, args ...string) (string, error) {
	fullArgs := append([]string{"-c", "safe.directory=*", "-c", "core.fsmonitor=false"}, args...)
	//nolint:gosec // G204,G702: fixed git executable with validated ref arguments.
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Dir = repoDir
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%w (%s)", err, strings.TrimSpace(errBuf.String()))
	}

	return string(out), nil
}

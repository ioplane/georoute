package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	helmChart    = "deploy/helm/georoute"
	helmRegistry = "oci://ghcr.io/ioplane/charts"
	helmPublish  = "helm-publish"
	helmTimeout  = 5 * time.Minute
)

var (
	errHelm         = errors.New("helm validation failed")
	errHelmExit     = errors.New("helm exited unsuccessfully")
	helmDigestLine  = regexp.MustCompile("^Digest:[ \t]+sha256:([a-f0-9]{64})$")
	helmRegistryURL = regexp.MustCompile("^oci://[a-z0-9][a-z0-9.-]*(:[0-9]+)?(/[a-z0-9]+([._-][a-z0-9]+)*)+$")
	githubRepoName  = regexp.MustCompile("^[a-zA-Z0-9-]+/[a-zA-Z0-9_][a-zA-Z0-9_.-]*$")
)

type helmRunner func(context.Context, string, ...string) (string, error)

type helmOptions struct {
	run                                          helmRunner
	chart, bin, tag, registry, outDir, digestOut string
	upload                                       bool
}

func runHelm(ctx context.Context, args []string, runner helmRunner) error {
	o := helmOptions{run: runner}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.StringVar(&o.chart, "chart", helmChart, "chart directory")
	flags.StringVar(&o.bin, "helm-bin", "helm", "Helm executable")
	if args[0] == helmPublish {
		tag := cmp.Or(os.Getenv("EXPECTED_TAG"), os.Getenv("GORELEASER_CURRENT_TAG"))
		flags.StringVar(&o.tag, "tag", tag, "verified release tag")
		flags.StringVar(&o.registry, "registry", helmRegistry, "OCI repository prefix")
		flags.StringVar(&o.outDir, "out-dir", "dist/helm", "chart archive directory")
		flags.StringVar(&o.digestOut, "digest-out", "dist/helm-digests.txt", "OCI digest file")
		flags.BoolVar(&o.upload, "upload-release", true, "attach chart and checksum to the GitHub release")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return fmt.Errorf("parse %s: %w", args[0], err)
	}
	if flags.NArg() != 0 || o.bin == "" {
		return errUsage
	}
	if err := validateChart(o.chart); err != nil {
		return err
	}
	if args[0] == helmPublish {
		return o.publish(ctx)
	}
	return o.check(ctx)
}

func validateChart(path string) error {
	if err := checkPackagePath(path); err != nil {
		return err
	}
	if strings.HasPrefix(path, "-") {
		return fmt.Errorf("%w: invalid chart path %q", errHelm, path)
	}
	root, err := openPackageDir(nil, path, false)
	if err != nil {
		return err
	}
	if _, err = readPackageFile(root, "Chart.yaml", maxManualBytes); err != nil {
		return errors.Join(err, root.Close())
	}
	err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return fmt.Errorf("%w: unsafe chart entry %q", errHelm, name)
		}
		return nil
	})
	if err = errors.Join(err, root.Close()); err != nil {
		return fmt.Errorf("inspect chart: %w", err)
	}
	return nil
}

type helmOutput []byte

func (out *helmOutput) Write(p []byte) (int, error) {
	if len(p) > maxDocumentBytes-len(*out) {
		return 0, fmt.Errorf("%w: command output too large", errHelm)
	}
	*out = append(*out, p...)
	return len(p), nil
}

func executeHelm(ctx context.Context, bin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, helmTimeout)
	defer cancel()
	//nolint:gosec // G702: -helm-bin is operator-selected. Helm receives separate arguments without a shell.
	cmd := exec.CommandContext(ctx, bin, args...)
	var out helmOutput
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() > 0 {
			return string(out), fmt.Errorf("%w: %s: %w: %s", errHelmExit, args[0], err, string(out))
		}
		return "", fmt.Errorf("execute Helm %s: %w", args[0], err)
	}
	return string(out), nil
}

func (o helmOptions) check(ctx context.Context) error {
	const setFlag = "--set"
	if _, err := o.run(ctx, o.bin, "lint", "--strict", o.chart); err != nil {
		return err
	}
	for _, scenario := range []struct {
		args       []string
		cron, full bool
	}{
		{},
		{args: []string{setFlag, "mode=cronjob"}, cron: true},
		{args: []string{
			setFlag, "serviceMonitor.enabled=true", setFlag, "networkPolicy.enabled=true",
			setFlag, "podDisruptionBudget.enabled=true",
		}, full: true},
	} {
		args := append([]string{"template", appName, o.chart}, scenario.args...)
		out, err := o.run(ctx, o.bin, args...)
		if err != nil {
			return err
		}
		if err := checkRendered(out, scenario.cron, scenario.full); err != nil {
			return fmt.Errorf("helm %v: %w", args, err)
		}
	}
	out, err := o.run(ctx, o.bin, "template", appName, o.chart, setFlag, "mode=invalid")
	if !errors.Is(err, errHelmExit) || !strings.Contains(out, "schema") || !strings.Contains(out, "'/mode'") {
		return fmt.Errorf("%w: expected schema rejection for invalid mode", errors.Join(errHelm, err))
	}
	return nil
}

func checkRendered(out string, cron, full bool) error {
	lines := make(map[string]bool)
	for line := range strings.SplitSeq(out, "\n") {
		lines[strings.TrimSpace(line)] = true
	}
	expected := map[string]bool{
		"kind: ConfigMap": true, "kind: ServiceAccount": true,
		"kind: Deployment": !cron, "kind: Service": !cron, "kind: CronJob": cron,
		"kind: NetworkPolicy": full, "kind: PodDisruptionBudget": full, "kind: ServiceMonitor": full,
		"runAsNonRoot: true": true, "readOnlyRootFilesystem: true": true,
		"runAsUser: 65532": true, "runAsGroup: 65532": true,
		"allowPrivilegeEscalation: false": true, "type: RuntimeDefault": true,
		"automountServiceAccountToken: false": true, "drop: [\"ALL\"]": true,
		"concurrencyPolicy: Forbid": cron, "backoffLimit: 0": cron,
		"path: /ready": !cron, "path: /live": !cron, "path: /metrics": full,
	}
	if !cron {
		expected["terminationGracePeriodSeconds: 600"] = true
		expected[`GEOROUTE_READY_MAX_AGE: "24h"`] = true
	}
	for line, want := range expected {
		if lines[line] != want {
			return fmt.Errorf("%w: expected %q present=%t", errHelm, line, want)
		}
	}
	for _, key := range []string{"GEOROUTE_REFRESH_INTERVAL:", "GEOROUTE_READY_MAX_AGE:", "GEOROUTE_HTTP_ADDR:"} {
		if strings.Contains(out, key) == cron {
			return fmt.Errorf("%w: unexpected daemon setting for %s", errHelm, key)
		}
	}
	return nil
}

func (o helmOptions) publish(ctx context.Context) error {
	tag, err := parseSemverTag(o.tag)
	if err != nil {
		return err
	}
	if tag.raw != o.tag || !helmRegistryURL.MatchString(o.registry) {
		return fmt.Errorf("%w: invalid tag or OCI registry", errHelm)
	}
	client := releaseAssetsFromEnv()
	if o.upload {
		if err = client.validate(); err != nil {
			return err
		}
	}
	version := strings.TrimPrefix(tag.raw, "v")
	name := appName + "-" + version + ".tgz"
	dest, err := o.openDigestDir(name)
	if err != nil {
		return err
	}
	archive, checksum, err := o.packageChart(ctx, name, version)
	if err != nil {
		return errors.Join(err, dest.Close())
	}
	digest, err := o.push(ctx, filepath.Join(o.outDir, name))
	if err != nil {
		return errors.Join(err, dest.Close())
	}
	ref := strings.TrimPrefix(o.registry, "oci://") + "/" + appName + ":" + version
	line := []byte(digest + "  " + ref + "\n")
	err = writeAtomicOutputAt(dest, filepath.Base(o.digestOut), line, outputFileMode)
	if err = errors.Join(err, dest.Close()); err != nil {
		return err
	}
	if !o.upload {
		return nil
	}
	return client.upload(ctx, o.tag, releaseFile{name, archive}, releaseFile{name + ".sha256", checksum})
}

func (o helmOptions) openDigestDir(name string) (*os.Root, error) {
	for _, path := range []string{o.outDir, o.digestOut} {
		if err := checkPackagePath(path); err != nil {
			return nil, err
		}
	}
	if strings.HasPrefix(filepath.Clean(o.outDir), "-") {
		return nil, fmt.Errorf("%w: invalid output directory", errHelm)
	}
	archive, err := filepath.Abs(filepath.Join(o.outDir, name))
	if err != nil {
		return nil, fmt.Errorf("resolve archive path: %w", err)
	}
	digest, err := filepath.Abs(o.digestOut)
	if err != nil {
		return nil, fmt.Errorf("resolve digest path: %w", err)
	}
	if digest == archive || digest == archive+".sha256" {
		return nil, fmt.Errorf("%w: digest path conflicts with chart output", errHelm)
	}
	root, err := openPackageDir(nil, filepath.Dir(digest), true)
	if err != nil {
		return nil, err
	}
	info, err := root.Lstat(filepath.Base(digest))
	if errors.Is(err, os.ErrNotExist) || (err == nil && info.Mode().IsRegular()) {
		return root, nil
	}
	return nil, fmt.Errorf("%w: invalid digest output", errors.Join(errHelm, err, root.Close()))
}

func (o helmOptions) packageChart(ctx context.Context, name, version string) ([]byte, []byte, error) {
	dir, err := openPackageDir(nil, o.outDir, true)
	if err != nil {
		return nil, nil, err
	}
	// GoReleaser cleans dist first. Never push a stale archive if packaging produces a different name.
	if _, err = dir.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("%w: expected unused output %s", errors.Join(errHelm, err, dir.Close()), name)
	}
	_, err = o.run(ctx, o.bin, "package", "--version", version, "--app-version", version,
		"--destination", o.outDir, o.chart)
	if err != nil {
		return nil, nil, errors.Join(err, dir.Close())
	}
	data, err := readPackageFile(dir, name, maxDocumentBytes)
	if err != nil {
		return nil, nil, errors.Join(err, dir.Close())
	}
	// Helm automatically uploads an adjacent provenance file.
	if _, err = dir.Lstat(name + ".prov"); !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("%w: unexpected %s.prov", errors.Join(errHelm, err, dir.Close()), name)
	}
	checksum := fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(data), name)
	err = writeAtomicOutputAt(dir, name+".sha256", checksum, outputFileMode)
	if err = errors.Join(err, dir.Close()); err != nil {
		return nil, nil, err
	}
	return data, checksum, nil
}

func (o helmOptions) push(ctx context.Context, path string) (string, error) {
	args := []string{"push", path, o.registry}
	dir := os.Getenv("DOCKER_CONFIG")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve Docker home: %w", err)
		}
		dir = filepath.Join(home, ".docker")
	}
	config := filepath.Join(dir, "config.json")
	if err := checkPackagePath(dir); err != nil {
		return "", err
	}
	root, err := openPackageDir(nil, dir, false)
	if errors.Is(err, os.ErrNotExist) {
		return o.pushWithArgs(ctx, args)
	}
	if err != nil {
		return "", err
	}
	info, err := root.Lstat("config.json")
	if closeErr := root.Close(); closeErr != nil {
		return "", fmt.Errorf("close Docker configuration directory: %w", errors.Join(err, closeErr))
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		// Helm can also use its own credential store.
	case err != nil:
		return "", fmt.Errorf("inspect Docker configuration: %w", err)
	case !info.Mode().IsRegular():
		return "", fmt.Errorf("%w: expected regular Docker configuration", errHelm)
	default:
		args = append(args, "--registry-config", config)
	}
	return o.pushWithArgs(ctx, args)
}

func (o helmOptions) pushWithArgs(ctx context.Context, args []string) (string, error) {
	out, err := o.run(ctx, o.bin, args...)
	if err != nil {
		return "", err
	}
	return helmDigest(out)
}

func helmDigest(output string) (string, error) {
	var digest string
	for line := range strings.SplitSeq(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "Digest:") {
			continue
		}
		match := helmDigestLine.FindStringSubmatch(line)
		if digest != "" || match == nil {
			return "", errInvalidDigest
		}
		digest = match[1]
	}
	if digest == "" {
		return "", errInvalidDigest
	}
	return digest, nil
}

type releaseAssets struct {
	api, uploads, repo, token string
}

func releaseAssetsFromEnv() releaseAssets {
	return releaseAssets{
		api: defaultGitHubAPI, uploads: "https://uploads.github.com",
		repo: os.Getenv("GITHUB_REPOSITORY"), token: os.Getenv("GITHUB_TOKEN"),
	}
}

type releaseFile struct {
	name string
	data []byte
}

type chartRelease struct {
	githubReleaseSummary

	Assets []struct {
		Name string `json:"name"`
		ID   int64  `json:"id"`
	} `json:"assets"`
	ID int64 `json:"id"`
}

func (c releaseAssets) validate() error {
	if !githubRepoName.MatchString(c.repo) {
		return fmt.Errorf("%w: malformed GITHUB_REPOSITORY", errPublishRelease)
	}
	if c.token == "" {
		return fmt.Errorf("%w: missing GITHUB_TOKEN", errPublishRelease)
	}
	for _, ch := range c.token {
		if ch <= 0x20 || ch >= 0x7f {
			return fmt.Errorf("%w: malformed GITHUB_TOKEN", errPublishRelease)
		}
	}
	return nil
}

func (c releaseAssets) upload(ctx context.Context, tag string, files ...releaseFile) error {
	path := "/repos/" + c.repo + "/releases/"
	body, status, err := getGitHubJSON(ctx, c.api+path+"tags/"+url.PathEscape(tag), c.token)
	if err != nil {
		return err
	}
	if status != http.StatusOK || len(body) >= maxGitHubRespBytes {
		return fmt.Errorf("%w: release lookup HTTP %d (%d bytes)", errReleaseNotConfirmed, status, len(body))
	}
	var rel chartRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return fmt.Errorf("decode release: %w", err)
	}
	if rel.ID <= 0 || rel.TagName != tag || rel.Draft == nil || *rel.Draft {
		return errReleaseNotConfirmed
	}
	for _, file := range files {
		if err := c.removeExisting(ctx, path, file.name, rel); err != nil {
			return err
		}
		endpoint := c.uploads + path + strconv.FormatInt(rel.ID, decimalBase) + "/assets?name=" + url.QueryEscape(file.name)
		if err := c.write(ctx, http.MethodPost, endpoint, file.data, http.StatusCreated); err != nil {
			return err
		}
	}
	return nil
}

func (c releaseAssets) removeExisting(ctx context.Context, path, name string, rel chartRelease) error {
	for _, asset := range rel.Assets {
		if asset.Name != name {
			continue
		}
		if asset.ID <= 0 {
			return errReleaseNotConfirmed
		}
		endpoint := c.api + path + "assets/" + strconv.FormatInt(asset.ID, decimalBase)
		return c.write(ctx, http.MethodDelete, endpoint, nil, http.StatusNoContent)
	}
	return nil
}

func (c releaseAssets) write(ctx context.Context, method, endpoint string, data []byte, want int) error {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("build release asset request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	resp, err := newNoRedirectGitHubClient().Do(req)
	if err != nil {
		return fmt.Errorf("execute release asset request: %w", err)
	}
	if resp.StatusCode != want {
		err = fmt.Errorf("%w: %s %s returned HTTP %d", errPublishRelease, method, endpoint, resp.StatusCode)
	}
	return errors.Join(err, resp.Body.Close())
}

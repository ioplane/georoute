package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	imageRepo     = "ghcr.io/ioplane/georoute"
	chartRepo     = "ghcr.io/ioplane/charts/georoute"
	bundleSuffix  = ".sigstore.json"
	cosignTimeout = 5 * time.Minute
)

var (
	checksumLine = regexp.MustCompile("^([a-fA-F0-9]{64})  ([a-zA-Z0-9][a-zA-Z0-9._+-]*)$")
	ociLine      = regexp.MustCompile("^(?:sha256:)?([a-fA-F0-9]{64})  ([a-zA-Z0-9./_:-]+)$")
)

type cosignRunner func(context.Context, string, ...string) error

func executeCosign(ctx context.Context, bin string, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, cosignTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	// The uploader needs the release token. Cosign uses OIDC and the Docker credential store.
	cmd.Env = slices.DeleteFunc(os.Environ(), func(s string) bool { return strings.HasPrefix(s, "GITHUB_TOKEN=") })
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("cosign %s: %w", args[0], err)
	}
	return nil
}

func runCosign(ctx context.Context, args []string, runner cosignRunner, client releaseAssets) error {
	flags := flag.NewFlagSet("cosign-sign", flag.ContinueOnError)
	tag := flags.String("tag", cmp.Or(os.Getenv("EXPECTED_TAG"), os.Getenv("GORELEASER_CURRENT_TAG")), "release tag")
	checksums := flags.String("checksums", "", "release SHA256SUMS")
	images := flags.String("oci-digests", "", "GoReleaser image digests")
	charts := flags.String("helm-digests", "", "Helm OCI digests")
	chart := flags.String("helm-checksum", "", "Helm archive checksum")
	dir := flags.String("helm-dir", "", "directory containing the versioned Helm checksum")
	bin := flags.String("cosign-bin", "cosign", "Cosign executable")
	upload := flags.Bool("upload-release", true, "attach signature bundles to the GitHub release")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("parse cosign-sign: %w", err)
	}
	if flags.NArg() != 0 || *bin == "" || *checksums == "" || *images == "" {
		return errUsage
	}
	if *upload {
		if err := client.validate(); err != nil {
			return err
		}
	}
	version, err := parseSemverTag(*tag)
	if err != nil {
		return err
	}
	if version.raw != *tag {
		return errInvalidReleaseTag
	}
	chartName := appName + "-" + strings.TrimPrefix(*tag, "v") + ".tgz"
	refs, err := signingRefs(*images, *charts, version, signingRepos{})
	if err != nil {
		return err
	}
	blobs, err := signingInputs(*checksums, *chart, *dir, chartName)
	if err != nil {
		return err
	}
	bundles, err := signArtifacts(ctx, runner, *bin, refs, blobs)
	if err != nil || !*upload {
		return err
	}
	return client.upload(ctx, version.raw, bundles...)
}

type signingRepos struct {
	image, chart string
}

func signingRefs(images, charts string, tag semverTag, allowed signingRepos) ([]string, error) {
	var refs []string
	seen := make(map[string]bool)
	inputs := []struct {
		path, repo string
		image      bool
	}{
		{images, cmp.Or(allowed.image, imageRepo), true},
		{charts, cmp.Or(allowed.chart, chartRepo), false},
	}
	for _, input := range inputs {
		if input.path == "" {
			continue
		}
		if strings.HasSuffix(input.path, bundleSuffix) {
			return nil, fmt.Errorf("%w: reserved bundle path %s", errPackageInput, input.path)
		}
		data, err := (packageOptions{}).read(nil, input.path, maxManualBytes)
		if err != nil {
			return nil, err
		}
		for line := range strings.SplitSeq(strings.TrimSuffix(string(data), "\n"), "\n") {
			m := ociLine.FindStringSubmatch(line)
			if m == nil || strings.HasSuffix(m[2], ":") {
				return nil, fmt.Errorf("%w in %s", errInvalidDigest, input.path)
			}
			repo, value := splitOCITag(m[2])
			if repo != input.repo || !matchesRelease(value, tag, input.image) {
				return nil, fmt.Errorf("%w in %s", errInvalidDigest, input.path)
			}
			ref := repo + "@sha256:" + strings.ToLower(m[1])
			if !seen[ref] {
				seen[ref] = true
				refs = append(refs, ref)
			}
		}
	}
	return refs, nil
}

func splitOCITag(ref string) (string, string) {
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		return ref[:i], ref[i+1:]
	}
	return ref, ""
}

func matchesRelease(value string, tag semverTag, image bool) bool {
	if value == "" || value == strings.TrimPrefix(tag.raw, "v") {
		return true
	}
	return image && (value == tag.raw || (value == "latest" && tag.prerelease == ""))
}

func signingInputs(checksums, chart, dir, chartName string) ([]releaseFile, error) {
	if dir != "" {
		if chart != "" {
			return nil, errUsage
		}
		if err := checkPackagePath(dir); err != nil {
			return nil, err
		}
		chart = filepath.Join(dir, chartName+".sha256")
	}
	if filepath.Base(checksums) != checksumPath {
		return nil, errPackageInput
	}
	var blobs []releaseFile
	for _, path := range []string{checksums, chart} {
		if path == "" {
			continue
		}
		data, err := readChecksum(path)
		if err != nil {
			return nil, err
		}
		name := filepath.Base(path)
		if path == chart {
			m := checksumLine.FindStringSubmatch(strings.TrimSuffix(string(data), "\n"))
			if name != chartName+".sha256" || m == nil || m[2] != chartName {
				return nil, fmt.Errorf("%w in %s", errInvalidDigest, path)
			}
		} else if !validChecksums(data) {
			return nil, fmt.Errorf("%w in %s", errInvalidDigest, path)
		}
		blobs = append(blobs, releaseFile{path, data})
	}
	return blobs, nil
}

func readChecksum(path string) ([]byte, error) {
	if err := checkPackagePath(path); err != nil {
		return nil, err
	}
	root, err := openPackageDir(nil, filepath.Dir(path), false)
	if err != nil {
		return nil, err
	}
	name := filepath.Base(path)
	data, err := readPackageFile(root, name, maxManualBytes)
	if err = errors.Join(err, checkOutput(root, name+bundleSuffix), root.Close()); err != nil {
		return nil, fmt.Errorf("check signing paths for %s: %w", path, err)
	}
	return data, nil
}

func validChecksums(data []byte) bool {
	for line := range strings.SplitSeq(strings.TrimSuffix(string(data), "\n"), "\n") {
		if !checksumLine.MatchString(line) {
			return false
		}
	}
	return true
}

func signArtifacts(
	ctx context.Context, runner cosignRunner, bin string, refs []string, blobs []releaseFile,
) ([]releaseFile, error) {
	// Sign private copies of the validated bytes. Cosign reopens both paths by name.
	dir, err := os.MkdirTemp("", "cimetadata-")
	if err != nil {
		return nil, fmt.Errorf("create signing directory: %w", err)
	}
	bundles, err := signBlobs(ctx, runner, bin, dir, blobs)
	if err = errors.Join(err, os.RemoveAll(dir)); err != nil {
		return nil, fmt.Errorf("sign release checksums: %w", err)
	}
	for _, ref := range refs {
		if err := runner(ctx, bin, "sign", "--yes", ref); err != nil {
			return nil, fmt.Errorf("sign %s: %w", ref, err)
		}
	}
	return bundles, nil
}

func signBlobs(ctx context.Context, runner cosignRunner, bin, dir string, blobs []releaseFile) ([]releaseFile, error) {
	bundles := make([]releaseFile, 0, len(blobs))
	for _, blob := range blobs {
		name := filepath.Base(blob.name)
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, blob.data, outputFileMode); err != nil {
			return nil, fmt.Errorf("stage %s: %w", name, err)
		}
		if err := runner(ctx, bin, "sign-blob", "--yes", "--bundle", path+bundleSuffix, path); err != nil {
			return nil, fmt.Errorf("sign %s: %w", name, err)
		}
		data, err := (packageOptions{}).read(nil, path+bundleSuffix, maxDocumentBytes)
		if err != nil {
			return nil, err
		}
		root, err := openPackageDir(nil, filepath.Dir(blob.name), false)
		if err != nil {
			return nil, err
		}
		err = writeAtomicOutputAt(root, name+bundleSuffix, data, outputFileMode)
		if err = errors.Join(err, root.Close()); err != nil {
			return nil, fmt.Errorf("publish bundle: %w", err)
		}
		bundles = append(bundles, releaseFile{name + bundleSuffix, data})
	}
	return bundles, nil
}

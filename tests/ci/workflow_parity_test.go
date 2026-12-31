package ci

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestQualitySuiteRunsReleaseChecks(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	data, err := os.ReadFile(filepath.Join(root, ".github", "scripts", "quality.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, gate := range []string{
		"gofmt -l",
		"go run honnef.co/go/tools/cmd/staticcheck@2025.1.1 ./...",
		"go vet ./...",
		"go run golang.org/x/vuln/cmd/govulncheck@v1.1.4",
		"select(.finding and .finding.osv != \"GO-2026-5932\")",
		"go build ./...",
		"unset RACE_BASE",
		"bash tests/ci/full-race.sh",
		"go test ./pkg/connectors -run '^TestSourceFixtureDetectorKeywordMatrix$' -race -count=1",
		"bash tests/e2e/run.sh",
		"go test ./pkg/telemetry/crash -count=1",
		"node --test workers/crash-relay/crash-relay.test.js",
		"go test -tags=detector_unit ./pkg/detectors/... -race -count=1 -timeout 15m",
		"make opf-native-test",
		"scripts/bindings.sh lib",
		"scripts/bindings.sh wheel",
		"scripts/bindings.sh smoke",
		"scripts/bindings.sh wasm",
		"scripts/bindings.sh wasm-smoke",
	} {
		if !strings.Contains(string(data), gate) {
			t.Errorf("quality suite omits %q", gate)
		}
	}
}

// TestReleaseStartsOnlyFromAGatedVersion pins the path from a merged VERSION
// to a release: main's push gate, then the tag, then release.yml on that tag.
func TestReleaseStartsOnlyFromAGatedVersion(t *testing.T) {
	read := func(path string) string {
		data, err := os.ReadFile(filepath.Join("..", "..", path))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if version := read("VERSION"); !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+\n$`).MatchString(version) {
		t.Errorf("VERSION = %q, want X.Y.Z", version)
	}
	tagger := read(".github/workflows/tag-release.yml")
	for _, required := range []string{
		"workflows: [quality-gate]",
		"branches: [main]",
		"github.event.workflow_run.event == 'push'",
		"github.event.workflow_run.conclusion == 'success'",
		"github.event.workflow_run.head_repository.full_name == github.repository",
		"permissions: {}",
		`-f ref="refs/tags/$tag"`,
	} {
		if !strings.Contains(tagger, required) {
			t.Errorf("tag-release.yml must contain %q", required)
		}
	}
	release := read(".github/workflows/release.yml")
	_, jobs, _ := strings.Cut(release, "\njobs:\n")
	if !strings.Contains(jobs, "  quality:\n    if: startsWith(github.ref, 'refs/tags/v')\n") || strings.Count(jobs, "\n    if: ") != 1 {
		t.Error("the quality job must refuse a dispatch on anything but a version tag")
	}
	for _, job := range regexp.MustCompile(`(?m)^  [a-z0-9-]+:\n(?:    .*\n)*?    runs-on:`).FindAllString(jobs, -1) {
		if !strings.HasPrefix(job, "  quality:") && !strings.Contains(job, "    needs: ") {
			t.Errorf("release job runs without the tag check: %q", job)
		}
	}
}

func TestReleaseWorkflowRemainsTagOnlyAndProvisionsJobTools(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	releaseData, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	release := string(releaseData)
	header := strings.SplitN(release, "jobs:", 2)[0]
	if !strings.Contains(header, "on:\n  push:\n    tags: ['v*']") || strings.Contains(header, "pull_request:") {
		t.Error("release.yml must publish only from version tag pushes")
	}

	setupGoJobs := strings.Count(release, "- uses: actions/setup-go@")
	if setupGoJobs != 4 || strings.Count(release, "cache: false") != setupGoJobs || strings.Contains(release, "cache: true") {
		t.Errorf("all %d release Go setup jobs must disable cache to avoid flash disk pressure", setupGoJobs)
	}

	cmakeInstall := strings.Index(release, "Install native build configuration tool")
	cmakeVersion := strings.Index(release, "cmake --version")
	if cmakeInstall < 0 || cmakeVersion < cmakeInstall || !strings.Contains(release, "sudo apt-get install -y --no-install-recommends cmake") {
		t.Error("native release job must install CMake before checking or building with it")
	}
}

func TestReleaseDraftMeasuresCleanFlashCapacityBeforeSerialBuilds(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	releaseData, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	release := string(releaseData)
	draftStart := strings.Index(release, "\n  draft:\n")
	if draftStart < 0 {
		t.Fatal("release.yml must define draft and finalize jobs")
	}
	finalizeStart := strings.Index(release[draftStart+1:], "\n  finalize:\n")
	if finalizeStart < 0 {
		t.Fatal("release.yml must define draft and finalize jobs")
	}
	draft := release[draftStart+1 : draftStart+1+finalizeStart]
	for _, required := range []string{
		"runs-on: blacksmith-2vcpu-ubuntu-2404-arm",
		"timeout-minutes: 30",
		"go clean -cache",
		`df -Pk "$GITHUB_WORKSPACE" /tmp`,
		"go env GOCACHE GOMODCACHE",
		`tee "$RUNNER_TEMP/disk-before-goreleaser.txt"`,
		"uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2",
		"name: release-draft-disk-before-goreleaser",
		"path: ${{ runner.temp }}/disk-before-goreleaser.txt",
		"if-no-files-found: error",
		"retention-days: 1",
		"args: release --clean --parallelism=1",
	} {
		if !strings.Contains(draft, required) {
			t.Errorf("release draft job must contain %q", required)
		}
	}
	staging := strings.Index(draft, "name: Validate native release inputs")
	capacity := strings.Index(draft, "name: Record clean Go build capacity")
	evidence := strings.Index(draft, "name: Preserve Go build capacity evidence")
	build := strings.Index(draft, "args: release --clean --parallelism=1")
	if staging < 0 || capacity < staging || evidence < capacity || build < evidence {
		t.Error("draft must stage native inputs, record capacity, preserve the evidence, then build")
	}
}

func TestReleasePublishesNativeAssetsInsideImmutableBoundary(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))

	if _, err := os.Stat(filepath.Join(root, ".github", "workflows", "release-native.yml")); !os.IsNotExist(err) {
		t.Fatalf("release-native.yml must not publish after the immutable release: %v", err)
	}

	releaseData, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	release := string(releaseData)
	if strings.Contains(release, "queue:") {
		t.Error("release.yml concurrency must not use the unsupported queue key")
	}
	for _, required := range []string{
		"group: ${{ github.workflow }}-release",
		"cancel-in-progress: false",
		"needs: [quality, native, bindings-lib, bindings-wasm, bindings-smoke-windows-amd64, bindings-smoke-windows-arm64]",
		"needs: draft",
		"actions/upload-artifact@",
		"actions/download-artifact@",
		"path: ${{ runner.temp }}/native-release",
		"Validate native release inputs",
		"install -m 0644",
		"Publish immutable release",
		"--field draft=false",
		"false:true) echo \"release is already immutable\"",
		"true:false)",
	} {
		if !strings.Contains(release, required) {
			t.Errorf("release.yml must contain %q", required)
		}
	}
	if strings.Contains(release, "gh release upload") {
		t.Error("release.yml must not attach assets after GoReleaser publishes")
	}
	if strings.Count(release, "contents: write") != 2 {
		t.Error("only the draft and finalize jobs may write release contents")
	}
	validation := strings.Index(release, "Validate native release inputs")
	staging := strings.Index(release, "install -m 0644")
	attestation := strings.LastIndex(release, "actions/attest-build-provenance@")
	publication := strings.Index(release, "Publish immutable release")
	if validation < 0 || staging < validation {
		t.Error("native files must be validated before workspace staging")
	}
	if attestation < 0 || publication < attestation {
		t.Error("immutable publication must follow every provenance attestation")
	}

	configData, err := os.ReadFile(filepath.Join(root, ".goreleaser.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	config := string(configData)
	for _, glob := range []string{
		"./dist-wasm/*.tgz",
		"./dist-provenance/ci-attestation.json*",
		"./dist-native/*.tar.gz",
		"./dist-native/*.tar.gz.sha256",
		"./dist-native/*.tar.gz.sigstore.json",
		"./dist-native/*.tar.gz.spdx.json",
	} {
		if !strings.Contains(config, glob) {
			t.Errorf("GoReleaser must publish native artifact glob %q", glob)
		}
	}
	if !strings.Contains(config, "draft: true") || !strings.Contains(config, "replace_existing_draft: true") {
		t.Error("GoReleaser must leave a replaceable draft for the final publication step")
	}
}

func TestBindingPublicationUsesImmutableAssets(t *testing.T) {
	data, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, job := range []string{"pypi", "verify-registries"} {
		_, tail, ok := strings.Cut(string(data), "\n  "+job+":\n")
		if !ok {
			t.Fatalf("missing %s job", job)
		}
		body := strings.SplitN(tail, "\n\n  ", 2)[0]
		if !strings.Contains(body, "bash .github/scripts/fetch-release-packages.sh") {
			t.Errorf("%s must verify the downloaded immutable packages", job)
		}
	}
}

func TestReleasePackageSet(t *testing.T) {
	dir := t.TempDir()
	platforms := []string{"manylinux_2_34_aarch64", "manylinux_2_35_x86_64", "macosx_11_0_arm64", "macosx_11_0_x86_64", "win_arm64"}
	for _, platform := range platforms {
		name := "pleno_dlp-1.2.3-py3-none-" + platform + ".whl"
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	manifest := func() ([]byte, error) {
		return exec.Command("python3", "../../.github/scripts/release-packages.py", "manifest", dir, "1.2.3").CombinedOutput()
	}
	if _, err := manifest(); err == nil {
		t.Fatal("accepted missing wheel")
	}
	wheel := "pleno_dlp-1.2.3-py3-none-win_amd64.whl"
	if err := os.WriteFile(filepath.Join(dir, wheel), []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
	output, err := manifest()
	if err != nil || !strings.Contains(string(output), wheel+"\":\"sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") {
		t.Fatalf("unexpected manifest: %s (%v)", output, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pleno-dlp-1.2.3.tgz"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := manifest(); err == nil {
		t.Fatal("accepted withdrawn npm tarball")
	}
	if err := os.Remove(filepath.Join(dir, "pleno-dlp-1.2.3.tgz")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "extra.whl"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := manifest(); err == nil {
		t.Fatal("accepted extra wheel")
	}
}

// TestFinalizePackageCountMatchesManifest keeps the finalize asset check in
// step with the wheel set that release-packages.py accepts.
func TestFinalizePackageCountMatchesManifest(t *testing.T) {
	script, err := os.ReadFile("../../.github/scripts/release-packages.py")
	if err != nil {
		t.Fatal(err)
	}
	_, platforms, _ := strings.Cut(string(script), "platforms = [")
	platforms, _, _ = strings.Cut(platforms, "]\n")
	n := strings.Count(platforms, "\"") / 2
	release, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("($packages | length == %d)", n)
	if !strings.Contains(string(release), want) {
		t.Errorf("finalize must expect %d packages: missing %q", n, want)
	}
}

package ci

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleaseVerifiesCIAttestationFirst(t *testing.T) {
	data, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, quality, _ := strings.Cut(string(data), "\n  quality:\n")
	quality, _, _ = strings.Cut(quality, "\n  native:\n")
	if !strings.Contains(quality, "run: bash .github/scripts/provenance.sh verify dist-provenance\n") {
		t.Error("the quality job must verify the CI attestation of the tagged commit")
	}
}

func TestCIAttestation(t *testing.T) {
	script, err := os.ReadFile("../../.github/scripts/provenance.sh")
	if err != nil {
		t.Fatal(err)
	}
	const boundary = "e28603aeadb544f96990140730c4a2ca41974196"
	work, bin := t.TempDir(), t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0755); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...)
		cmd.Dir = work
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	commit := func(name string) string {
		t.Helper()
		write(filepath.Join(work, name), name)
		git("add", "-A")
		git("commit", "-qm", name)
		return git("rev-parse", "HEAD")
	}
	git("init", "-qb", "main")
	old := commit("old")
	path := filepath.Join(work, ".github", "scripts", "provenance.sh")
	// The fixture cannot contain the real boundary commit, so its first commit stands in.
	write(path, strings.ReplaceAll(string(script), boundary, old))
	attested := commit("attested")
	unsigned := commit("unsigned")
	sha := commit("tip")
	git("update-ref", "refs/remotes/origin/main", sha)

	// The gh stub answers from files; --jq is applied with jq as gh does.
	write(filepath.Join(bin, "gh"), `#!/bin/bash
if [ "$1 $2" = "run download" ]; then
  while [ "$1" != --dir ]; do shift; done
  mkdir -p "$2"; cp "$STORE"/* "$2"; exit
fi
case $2 in
  */runs?*head_sha=*) body=$RUN ;;
  */runs?*) body=$HEADS ;;
  */commits/*) case " $UNVERIFIED " in *" ${2##*/} "*) v=false ;; *) v=true ;; esac
    body="{\"commit\":{\"verification\":{\"verified\":$v}}}" ;;
  *) exit 1 ;;
esac
jq -r "$4" <<<"$body"
`)
	// The cosign stub signs with a copy, and accepts it only for the pinned identity.
	write(filepath.Join(bin, "cosign"), `#!/bin/bash
if [ "$1" = sign-blob ]; then cp "$5" "$4"; exit; fi
case "$*" in *"--certificate-identity https://github.com/o/r/.github/workflows/quality-gate.yml@refs/heads/main "*"--certificate-github-workflow-sha $GITHUB_SHA "*) ;; *) exit 1 ;; esac
cmp "$3" "${@: -1}"
`)
	run := func(mode, dir string, env ...string) (string, error) {
		cmd := exec.Command("bash", path, mode, dir)
		cmd.Dir = work
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "GITHUB_REPOSITORY=o/r", "GITHUB_SHA="+sha,
			"GITHUB_SERVER_URL=https://github.com", "GITHUB_RUN_ID=7", "GITHUB_RUN_ATTEMPT=1",
			"GITHUB_WORKFLOW_REF=o/r/.github/workflows/quality-gate.yml@refs/heads/main", "QUALITY=success", "UNVERIFIED=",
			`HEADS={"workflow_runs":[{"head_sha":"`+attested+`"},{"head_sha":"`+old+`"}]}`, `RUN={"workflow_runs":[{"id":7}]}`)
		cmd.Env = append(cmd.Env, env...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	type statement struct {
		Subject   []struct{ Digest map[string]string }
		Predicate struct {
			TrustBase string
			Passed    bool
			Checks    []struct{ Name, Result string }
		}
	}
	noRuns := `HEADS={"workflow_runs":[]}`
	stores := map[string]string{}
	for name, tc := range map[string]struct {
		env          []string
		base         string
		signed, pass bool
	}{
		"pass":                 {nil, attested, true, true},
		"suite failed":         {[]string{"QUALITY=failure"}, attested, true, false},
		"unsigned commit":      {[]string{"UNVERIFIED=" + unsigned}, attested, false, false},
		"before trust base":    {[]string{"UNVERIFIED=" + old + " " + attested}, attested, true, true},
		"no attested run":      {[]string{noRuns}, old, true, true},
		"unattested run":       {[]string{`HEADS={"workflow_runs":[{"head_sha":"` + old + `"}]}`, "UNVERIFIED=" + attested}, old, false, false},
		"run off this history": {[]string{`HEADS={"workflow_runs":[{"head_sha":"` + strings.Repeat("a", 40) + `"}]}`}, old, true, true},
	} {
		t.Run("attest "+name, func(t *testing.T) {
			dir := filepath.Join(bin, strings.ReplaceAll(name, " ", "-"))
			out, err := run("attest", dir, tc.env...)
			if (err == nil) != tc.pass {
				t.Fatalf("err=%v, want pass=%t\n%s", err, tc.pass, out)
			}
			data, err := os.ReadFile(filepath.Join(dir, "ci-attestation.json"))
			if err != nil {
				t.Fatalf("a failure must be recorded too: %v\n%s", err, out)
			}
			var got statement
			if err := json.Unmarshal(data, &got); err != nil {
				t.Fatal(err)
			}
			signed := got.Predicate.Checks[0].Result == "PASSED"
			if got.Subject[0].Digest["gitCommit"] != sha || got.Predicate.TrustBase != tc.base || got.Predicate.Passed != tc.pass || signed != tc.signed {
				t.Errorf("unexpected statement: %s", data)
			}
		})
		stores[name] = filepath.Join(bin, strings.ReplaceAll(name, " ", "-"))
	}

	tampered := filepath.Join(bin, "tampered")
	good, err := os.ReadFile(filepath.Join(stores["pass"], "ci-attestation.json"))
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(tampered, "ci-attestation.json"), strings.Replace(string(good), "PASSED", "FAILED", 1))
	write(filepath.Join(tampered, "ci-attestation.json.sigstore.json"), string(good))
	for name, tc := range map[string]struct {
		store string
		env   []string
		want  bool
	}{
		"pass":         {stores["pass"], nil, true},
		"failed suite": {stores["suite failed"], nil, false},
		"tampered":     {tampered, nil, false},
		"no main run":  {stores["pass"], []string{`RUN={"workflow_runs":[]}`}, false},
	} {
		t.Run("verify "+name, func(t *testing.T) {
			out, err := run("verify", filepath.Join(t.TempDir(), "out"), append(tc.env, "STORE="+tc.store)...)
			if (err == nil) != tc.want {
				t.Fatalf("err=%v, want pass=%t\n%s", err, tc.want, out)
			}
		})
	}
	git("commit", "--allow-empty", "-qm", "off main")
	sha = git("rev-parse", "HEAD")
	if out, err := run("verify", t.TempDir(), "STORE="+stores["pass"]); err == nil {
		t.Fatalf("accepted a commit that is not on main\n%s", out)
	}
}

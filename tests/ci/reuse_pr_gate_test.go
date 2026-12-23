package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestReusePRGateRequiresSuiteOnSameTree(t *testing.T) {
	script, err := filepath.Abs("../../.github/scripts/reuse-pr-gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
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
	commit := func(name, body string) string {
		t.Helper()
		if err := os.WriteFile(filepath.Join(work, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		git("add", "-A")
		git("commit", "-qm", name)
		return git("rev-parse", "HEAD")
	}
	git("init", "-qb", "main")
	base := commit("base", "1")
	git("switch", "-qc", "topic")
	head := commit("topic", "1")
	git("switch", "-q", "main")
	parent := commit("other", "1") // the head is behind main, so only the merge has the tested tree
	git("merge", "-q", "--squash", "topic")
	git("commit", "-qm", "squash")
	merged := git("rev-parse", "HEAD")
	altered := commit("extra", "1")
	git("reset", "-q", "--hard", parent)
	git("merge", "-q", "--squash", "topic")
	evil := commit("extra", "1") // one commit on parent, but with content the pull request never had

	const (
		pulls   = `[{"number":7,"merged_at":"2026-12-23T12:00:00Z","merge_commit_sha":"SHA","base":{"ref":"main"},"head":{"sha":"HEAD","repo":{"full_name":"o/r"}}}]`
		push    = `{"workflow_runs":[{"created_at":"2026-12-23T10:00:00Z"}]}`
		prRun   = `{"workflow_runs":[{"id":9,"head_sha":"HEAD","event":"pull_request","conclusion":"success","created_at":"2026-12-23T11:00:00Z"}]}`
		jobs    = `{"jobs":[{"name":"quality-gate","conclusion":"success","steps":[{"name":"Run quality suite","conclusion":"success"}]}]}`
		noRuns  = `{"workflow_runs":[]}`
		noPulls = `[]`
	)
	type api struct{ sha, before, pulls, push, prRun, jobs string }
	good := api{merged, parent, pulls, push, prRun, jobs}
	with := func(change func(*api)) api { c := good; change(&c); return c }
	for name, tc := range map[string]struct {
		api
		want bool
	}{
		"same tree":          {good, true},
		"different content":  {with(func(a *api) { a.sha = evil }), false},
		"several commits":    {with(func(a *api) { a.sha, a.before = altered, parent }), false},
		"wrong previous tip": {with(func(a *api) { a.before = base }), false},
		"direct push":        {with(func(a *api) { a.pulls = noPulls }), false},
		"fork":               {with(func(a *api) { a.pulls = strings.Replace(pulls, "o/r", "x/r", 1) }), false},
		"unmerged":           {with(func(a *api) { a.pulls = strings.Replace(pulls, `"2026-12-23T12:00:00Z"`, "null", 1) }), false},
		"tested older main":  {with(func(a *api) { a.prRun = strings.Replace(prRun, "T11:00:00Z", "T09:00:00Z", 1) }), false},
		"tested during move": {with(func(a *api) { a.prRun = strings.Replace(prRun, "T11:00:00Z", "T10:00:30Z", 1) }), false},
		"unknown main time":  {with(func(a *api) { a.push = noRuns }), false},
		"no run":             {with(func(a *api) { a.prRun = noRuns }), false},
		"other head":         {with(func(a *api) { a.prRun = strings.Replace(prRun, "HEAD", base, 1) }), false},
		"treewitness only":   {with(func(a *api) { a.jobs = strings.Replace(jobs, `suite","conclusion":"success"`, `suite","conclusion":"skipped"`, 1) }), false},
		"api error":          {with(func(a *api) { a.jobs = "" }), false},
	} {
		t.Run(name, func(t *testing.T) {
			bin := t.TempDir()
			for file, body := range map[string]string{"pulls": tc.pulls, "push": tc.push, "pr": tc.prRun, "jobs": tc.jobs} {
				body = strings.NewReplacer("SHA", tc.sha, "HEAD", head).Replace(body)
				if err := os.WriteFile(filepath.Join(bin, file), []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			stub := `#!/bin/sh
d='` + bin + `'
case "$2" in
  */commits/*/pulls) f=pulls ;;
  *head_sha=` + tc.before + `*event=push*) f=push ;;
  *head_sha=` + head + `*event=pull_request*) f=pr ;;
  */runs/9/jobs) f=jobs ;;
  *) exit 1 ;;
esac
[ -s "$d/$f" ] || exit 1
cat "$d/$f"
`
			if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(stub), 0755); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", script, tc.sha, tc.before)
			cmd.Dir = work
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "GITHUB_REPOSITORY=o/r")
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.want {
				t.Fatalf("reused=%t, want %t\n%s", err == nil, tc.want, out)
			}
		})
	}
}

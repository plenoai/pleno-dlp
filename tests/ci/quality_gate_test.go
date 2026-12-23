package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const gateSHA = "0123456789012345678901234567890123456789"

// fakeGH puts a gh stub on PATH that prints out and exits with code. The
// stub rejects a query that does not name the check the Treewitness App posts.
func fakeGH(t *testing.T, out, code string) []string {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "out"), []byte(out), 0600); err != nil {
		t.Fatal(err)
	}
	stub := "#!/bin/sh\ncase \"$*\" in *'check_name=Treewitness%20%2F%20local-quality&'*) ;; *) exit 1 ;; esac\ncat '" + filepath.Join(bin, "out") + "'\nexit " + code + "\n"
	if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(stub), 0755); err != nil {
		t.Fatal(err)
	}
	return append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "GITHUB_REPOSITORY=o/r",
		"TREEWITNESS_ATTEMPTS=2", "TREEWITNESS_INTERVAL=0")
}

func TestTreewitnessStatusPassesOnlyOnOfficialSuccess(t *testing.T) {
	run := `{"id":1,"name":"Treewitness / local-quality","app":{"id":6070083},"head_sha":"` + gateSHA + `","status":"completed","conclusion":"success"}`
	newer := strings.Replace(run, `"id":1,`, `"id":2,`, 1)
	for name, tc := range map[string]struct {
		runs, code string
		want       bool
	}{
		"success":       {run, "0", true},
		"failure":       {strings.Replace(run, `"success"`, `"failure"`, 1), "0", false},
		"newer failure": {run + "," + strings.Replace(newer, `"success"`, `"failure"`, 1), "0", false},
		"pending":       {strings.Replace(run, `"completed","conclusion":"success"`, `"queued","conclusion":null`, 1), "0", false},
		"missing":       {"", "0", false},
		"wrong app":     {strings.Replace(run, "6070083", "15368", 1), "0", false},
		"wrong name":    {strings.Replace(run, "Treewitness / local-quality", "Treewitness", 1), "0", false},
		"wrong commit":  {strings.Replace(run, gateSHA, strings.Repeat("a", 40), 1), "0", false},
		"api error":     {run, "1", false},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command("bash", "../../.github/scripts/treewitness-status.sh", gateSHA)
			cmd.Env = fakeGH(t, `{"check_runs":[`+tc.runs+`]}`, tc.code)
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.want {
				t.Fatalf("passed=%t, want %t\n%s", err == nil, tc.want, out)
			}
		})
	}
}

func TestQualityGateAlwaysReportsAndFallsBackToSuite(t *testing.T) {
	data, err := os.ReadFile("../../.github/workflows/quality-gate.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			If              string
			ContinueOnError any `yaml:"continue-on-error"`
			Permissions     map[string]string
			Steps           []struct {
				If              string
				Run             string
				ContinueOnError any `yaml:"continue-on-error"`
			}
		}
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}
	gate, ok := workflow.Jobs["quality-gate"]
	if !ok || len(workflow.Jobs) != 1 {
		t.Fatal("quality-gate.yml must define only the required quality-gate job")
	}
	if gate.If != "" || gate.ContinueOnError != nil {
		t.Error("a skipped or tolerated required check counts as passed")
	}
	for scope, access := range gate.Permissions {
		if access != "read" {
			t.Errorf("quality-gate runs pull request code and must not hold %s: %s", scope, access)
		}
	}
	suite := false
	for _, step := range gate.Steps {
		if step.ContinueOnError != nil {
			t.Error("quality-gate steps must not tolerate failure")
		}
		if step.Run == "bash .github/scripts/local-run.sh run" {
			suite = step.If == "steps.treewitness.outputs.passed != 'true' && steps.reuse.outputs.passed != 'true'"
		}
	}
	if !suite {
		t.Error("quality-gate must run the suite unless Treewitness or a reused result passed")
	}
}

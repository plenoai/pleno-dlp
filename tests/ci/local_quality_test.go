package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestWorkflowsVerifyLocalQuality(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	for name, job := range map[string]string{"test": "verify", "release": "quality"} {
		data, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", ".github", "workflows", name+".yml"))
		if err != nil {
			t.Fatal(err)
		}
		var workflow struct {
			Jobs map[string]struct {
				Steps []struct {
					Run string
				}
			}
		}
		if err := yaml.Unmarshal(data, &workflow); err != nil {
			t.Fatal(err)
		}
		if name == "test" && len(workflow.Jobs) != 1 {
			t.Error("main must run only the quality verification job")
		}
		var commands []string
		for _, step := range workflow.Jobs[job].Steps {
			if step.Run != "" {
				commands = append(commands, step.Run)
			}
		}
		if strings.Join(commands, "\n") != "bash .github/scripts/verify-quality.sh" {
			t.Errorf("%s.%s must run the shared verifier, got %q", name, job, commands)
		}
	}
}

func TestLocalRecordBindsPassingSuiteToTree(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	work := t.TempDir()
	scripts := filepath.Join(work, ".github", "scripts")
	if err := os.MkdirAll(scripts, 0755); err != nil {
		t.Fatal(err)
	}
	recorder, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", ".github", "scripts", "local-run.sh"))
	if err != nil {
		t.Fatal(err)
	}
	write := func(path, contents string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), 0755); err != nil {
			t.Fatal(err)
		}
	}
	run := func(success bool, args ...string) {
		t.Helper()
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Dir = work
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
		out, err := cmd.CombinedOutput()
		if (err == nil) != success {
			t.Fatalf("%v: got %v, want success=%t\n%s", args, err, success, out)
		}
	}
	commit := func() {
		t.Helper()
		run(true, "git", "add", ".")
		run(true, "git", "-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "-qm", "fixture")
	}
	entry := filepath.Join(scripts, "local-run.sh")
	write(entry, string(recorder))
	write(filepath.Join(scripts, "local-quality.sh"), "exit 0\n")
	run(true, "git", "init", "-q")
	commit()
	run(false, "bash", entry, "verify")
	run(true, "bash", entry, "run")
	commit()
	run(true, "bash", entry, "verify")
	write(filepath.Join(scripts, "local-quality.sh"), "exit 1\n")
	commit()
	run(false, "bash", entry, "verify")
	run(false, "bash", entry, "run")
	run(false, "bash", entry, "verify")
}
func TestTreewitnessCheck(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	filter := filepath.Join(filepath.Dir(file), "..", "..", ".github", "scripts", "treewitness-check.jq")
	valid := `{"id":1,"app":{"id":6070083},"name":"Treewitness","head_sha":"abc","status":"completed","conclusion":"success"}`
	legacy := strings.NewReplacer(`"id":1`, `"id":3`, "Treewitness", "Treewitness / local-quality").Replace(valid)
	failed := strings.Replace(valid, "success", "failure", 1)
	pending := strings.NewReplacer(`"id":1`, `"id":2`, "completed", "in_progress", `"success"`, "null").Replace(valid)
	for name, test := range map[string]struct {
		runs string
		want bool
	}{
		"success":              {valid, true},
		"legacy only":          {legacy, true},
		"missing":              {"", false},
		"wrong app":            {strings.Replace(valid, "6070083", "1", 1), false},
		"stale":                {strings.Replace(valid, "abc", "def", 1), false},
		"unknown name":         {strings.Replace(valid, "Treewitness", "other", 1), false},
		"latest pending":       {pending + "," + valid, false},
		"pending beats legacy": {pending + "," + legacy, false},
		"failure beats legacy": {legacy + `]} {"check_runs":[` + failed, false},
		"success beats legacy": {valid + "," + strings.Replace(legacy, "success", "failure", 1), true},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command("jq", "-se", "--arg", "sha", "abc", "-f", filter)
			cmd.Stdin = strings.NewReader(`{"check_runs":[` + test.runs + `]}`)
			out, err := cmd.CombinedOutput()
			if (err == nil) != test.want {
				t.Fatalf("result %s, error %v", out, err)
			}
		})
	}
}

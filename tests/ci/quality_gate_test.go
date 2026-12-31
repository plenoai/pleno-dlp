package ci

import (
	"os"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestQualityGateAlwaysReportsAndSignsOnlyMain(t *testing.T) {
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
	attest := workflow.Jobs["attest"]
	if !ok || len(workflow.Jobs) != 2 {
		t.Fatal("quality-gate.yml must define only the quality-gate and attest jobs")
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
		if step.Run == "bash .github/scripts/quality.sh" {
			suite = step.If == "steps.reuse.outputs.passed != 'true'"
		}
	}
	if !suite {
		t.Error("quality-gate must run the suite unless a reused result passed")
	}
	if attest.If != "!cancelled() && github.event_name == 'push'" || attest.Permissions["id-token"] != "write" {
		t.Error("only a push to main may sign a CI attestation")
	}
}

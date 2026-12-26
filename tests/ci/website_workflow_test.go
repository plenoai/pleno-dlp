package ci

import (
	"maps"
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The Pages site also serves anonymize/website, whose Vite base must match the
// directory that the workflow copies the build into.
func TestWebsiteDeploysAnonymizeSite(t *testing.T) {
	workflow, err := os.ReadFile("../../.github/workflows/website.yml")
	if err != nil {
		t.Fatal(err)
	}
	config, err := os.ReadFile("../../anonymize/website/vite.config.ts")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"- 'anonymize/website/**'",
		"pnpm --dir anonymize/website build",
		"cp -R anonymize/website/dist website/anonymize\n",
	} {
		if !strings.Contains(string(workflow), want) {
			t.Errorf("website.yml lacks %q", want)
		}
	}
	if !strings.Contains(string(config), "base: '/pleno-dlp/anonymize/',") {
		t.Error("the Vite base must be /pleno-dlp/anonymize/")
	}
}

// deploy-pages lists the run's artifacts once and fails when the upload is not
// visible yet, so it must not share a job with the upload.
func TestWebsiteDeploysFromSeparateJob(t *testing.T) {
	data, err := os.ReadFile("../../.github/workflows/website.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Needs       string
			Permissions map[string]string
			Steps       []struct{ Uses string }
		}
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}
	build, deploy := workflow.Jobs["build"], workflow.Jobs["deploy"]

	uploads := false
	for _, step := range build.Steps {
		uploads = uploads || strings.HasPrefix(step.Uses, "actions/upload-pages-artifact@")
	}
	if !uploads {
		t.Error("build must upload the Pages artifact")
	}
	if want := map[string]string{"contents": "read", "pages": "read"}; !maps.Equal(build.Permissions, want) {
		t.Errorf("build permissions = %v, want %v", build.Permissions, want)
	}
	if deploy.Needs != "build" {
		t.Errorf("deploy needs = %q, want build", deploy.Needs)
	}
	if len(deploy.Steps) != 1 || !strings.HasPrefix(deploy.Steps[0].Uses, "actions/deploy-pages@") {
		t.Errorf("deploy must only run actions/deploy-pages, got %v", deploy.Steps)
	}
	if want := map[string]string{"pages": "write", "id-token": "write"}; !maps.Equal(deploy.Permissions, want) {
		t.Errorf("deploy permissions = %v, want %v", deploy.Permissions, want)
	}
}

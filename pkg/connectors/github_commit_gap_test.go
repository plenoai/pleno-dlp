package connectors

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/plenoai/pleno-dlp/pkg/engine"
	"github.com/plenoai/pleno-dlp/pkg/sources"
)

// A commit over the raw diff path limit must not stop later commits, the
// checkpoint, or its own retry on the next run.
func TestGitHubHistorySkipsFailedCommitAndRetriesIt(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "acme", "huge")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	git := func(stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=T", "-c", "user.email=[PII:EMAIL]", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	git("", "init", "-q", "-b", "main")
	blob := func(body string) string { return git(body, "hash-object", "-w", "--stdin") }
	commit := func(parent, tree string) string {
		args := []string{"commit-tree", tree, "-m", "c"}
		if parent != "" {
			args = append(args, "-p", parent)
		}
		return git("", args...)
	}
	entry := func(body, name string) string { return fmt.Sprintf("100644 blob %s\t%s\n", blob(body), name) }
	before, after := entry("marker-before\n", "a"), entry("marker-after\n", "c")
	var many strings.Builder
	filler := blob("x\n")
	for i := range 65537 {
		fmt.Fprintf(&many, "100644 blob %s\tb%06d\n", filler, i)
	}
	first := commit("", git(before, "mktree"))
	huge := commit(first, git(before+many.String(), "mktree"))
	last := commit(huge, git(before+many.String()+after, "mktree"))
	git("", "update-ref", "refs/heads/main", last)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		r := githubRepoRef{Name: "huge", Visibility: "private", Size: 1, PushedAt: "2026-01-01T00:00:00Z"}
		r.Owner.Login = "acme"
		writeJSON(t, w, []githubRepoRef{r})
	}))
	t.Cleanup(srv.Close)
	cfg := Config{
		"token": "[REDACTED]", "org": "acme", "api_base": srv.URL, "trufflehog_compatible": "true",
		"clone_url_template": filepath.Join(root, "{owner}", "{repo}"), "publish_partial_repository_state": "true",
	}
	run := func() (string, githubRepoIncrementalState) {
		t.Helper()
		var seen strings.Builder
		err := scanGitHub(context.Background(), cfg, func(data []byte, _ sources.Metadata) error {
			seen.Write(data)
			return nil
		})
		var degraded *engine.DegradedError
		if !errors.As(err, &degraded) || degraded.Total != 1 {
			t.Fatalf("error = %v, want the skipped commit reported as one gap", err)
		}
		state, err := loadGitHubIncrementalState(cfg[configKeyIncrementalNextState])
		if err != nil {
			t.Fatal(err)
		}
		return seen.String(), state.Surfaces["repository-history"]["acme/huge"]
	}

	seen, state := run()
	if !strings.Contains(seen, "marker-before") || !strings.Contains(seen, "marker-after") {
		t.Fatalf("commits around the failure were not scanned: %q", seen)
	}
	if state.RefHeads["refs/heads/main"] != last || !slices.Equal(state.RetryCommits, []string{huge}) {
		t.Fatalf("heads=%v retry=%v, want head %s and retry %s", state.RefHeads, state.RetryCommits, last, huge)
	}

	cfg[configKeyIncrementalPreviousState] = cfg[configKeyIncrementalNextState]
	seen, state = run()
	if strings.Contains(seen, "marker") {
		t.Fatalf("scanned commits were walked again: %q", seen)
	}
	if !slices.Equal(state.RetryCommits, []string{huge}) {
		t.Fatalf("retry = %v, want %s kept until it succeeds", state.RetryCommits, huge)
	}
}

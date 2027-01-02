package git

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/plenoai/pleno-dlp/pkg/engine"
	"github.com/plenoai/pleno-dlp/pkg/sources"
)

func gitOut(t *testing.T, dir, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return strings.TrimSpace(string(out))
}

// buildGapRepo returns a linear history f0..f4 and its commits, oldest first.
func buildGapRepo(t *testing.T) (string, []string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	gitRun(t, dir, "init", "-q", "-b", "main")
	for i := range 5 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%d.txt", i)), []byte(fmt.Sprintf("marker-%d\n", i)), 0o600); err != nil {
			t.Fatal(err)
		}
		gitRun(t, dir, "add", "-A")
		gitRun(t, dir, "commit", "-qm", "c")
	}
	return dir, strings.Fields(gitOut(t, dir, "", "rev-list", "--reverse", "HEAD"))
}

func removeObject(t *testing.T, dir, id string) {
	t.Helper()
	if err := os.Remove(filepath.Join(dir, ".git", "objects", id[:2], id[2:])); err != nil {
		t.Fatal(err)
	}
}

func scanGaps(t *testing.T, cfg Config) (*Source, map[string]bool, error) {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	src := &Source{}
	if err := src.Init(context.Background(), "git", 0, 0, false, raw, 1); err != nil {
		t.Fatal(err)
	}
	ch := make(chan *sources.Chunk)
	done := make(chan error, 1)
	go func() { done <- src.Chunks(context.Background(), ch); close(ch) }()
	seen := map[string]bool{}
	for c := range ch {
		for i := range 5 {
			if strings.Contains(string(c.Data), fmt.Sprintf("marker-%d", i)) {
				seen[fmt.Sprintf("marker-%d", i)] = true
			}
		}
	}
	return src, seen, <-done
}

func TestIsolateCommitFailuresSkipsOnlyBrokenCommits(t *testing.T) {
	for _, broken := range [][]int{{0}, {2}, {4}, {1, 2}, {0, 4}} {
		t.Run(fmt.Sprint(broken), func(t *testing.T) {
			dir, commits := buildGapRepo(t)
			var want []string
			for _, i := range broken {
				want = append(want, commits[i])
				removeObject(t, dir, gitOut(t, dir, "", "rev-parse", fmt.Sprintf("%s:f%d.txt", commits[i], i)))
			}
			src, seen, err := scanGaps(t, Config{Repo: dir, AllBranches: true, TrufflehogCompatible: true, IsolateCommitFailures: true})
			var degraded *engine.DegradedError
			if !errors.As(err, &degraded) {
				t.Fatalf("error = %v, want coverage gaps", err)
			}
			got, ok := src.FailedCommits(err, nil)
			if !ok || !slices.Equal(got, want) {
				t.Fatalf("failed commits = %v (%v), want %v; err=%v", got, ok, want, err)
			}
			for i := range 5 {
				if marker := fmt.Sprintf("marker-%d", i); seen[marker] == slices.Contains(broken, i) {
					t.Errorf("%s scanned = %v", marker, seen[marker])
				}
			}
		})
	}
}

func TestRetryCommitsAreScannedBehindIncrementalHead(t *testing.T) {
	dir, commits := buildGapRepo(t)
	raw, _ := json.Marshal(Config{Repo: dir, AllBranches: true, TrufflehogCompatible: true, IsolateCommitFailures: true,
		RetryCommits: []string{commits[1], strings.Repeat("a", 40)}})
	src := &Source{}
	if err := src.Init(context.Background(), "git", 0, 0, false, raw, 1); err != nil {
		t.Fatal(err)
	}
	if err := src.SetIncrementalState(json.RawMessage(fmt.Sprintf(`{"version":1,"head":%q}`, commits[4]))); err != nil {
		t.Fatal(err)
	}
	ch := make(chan *sources.Chunk, 64)
	if err := src.Chunks(context.Background(), ch); err != nil {
		t.Fatal(err)
	}
	close(ch)
	var all strings.Builder
	for c := range ch {
		all.Write(c.Data)
	}
	if all.String() != "marker-1\n" {
		t.Fatalf("scanned %q, want only the retried commit", all.String())
	}
}

func TestFailedCommitsRejectsUnattributedFailures(t *testing.T) {
	src := &Source{repoAbs: "/r"}
	coverage := func(source string, total int) error {
		return &engine.DegradedError{Total: total, Failures: []engine.ScanFailure{{Kind: engine.FailureSource, Source: source, Err: errors.New("x")}}}
	}
	id := strings.Repeat("a", 40)
	if got, ok := src.FailedCommits(coverage("/r@"+id+":tree-diff", 1), nil); !ok || len(got) != 1 || got[0] != id {
		t.Fatalf("attributed = %v, %v", got, ok)
	}
	for name, err := range map[string]error{
		"repository level": coverage("/r@native-log", 1),
		"truncated":        coverage("/r@"+id+":tree-diff", 2),
		"fatal":            errors.Join(coverage("/r@"+id+":tree-diff", 1), errors.New("disk full")),
	} {
		if _, ok := src.FailedCommits(err, nil); ok {
			t.Errorf("%s failure was attributed to commits", name)
		}
	}
}

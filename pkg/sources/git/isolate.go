package git

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"

	"github.com/plenoai/pleno-dlp/pkg/engine"
	"github.com/plenoai/pleno-dlp/pkg/sources"
	"github.com/plenoai/pleno-dlp/pkg/termsafe"
)

// maxIsolatedCommits bounds the extra git processes one walk may start. A
// repository with more failing commits has a repository-level problem.
const maxIsolatedCommits = 1000

// walkCommitsIsolated renders commits in order and skips only those that fail:
// a commit that stops the stream is rendered alone, recorded as a gap if it
// fails again, and the walk resumes behind it. first is the failure that
// stopped an earlier stream over the same commits, or nil to start fresh.
// The result is nil, a coverage-only error, or a fatal error.
func (s *Source) walkCommitsIsolated(ctx context.Context, repo *gogit.Repository, gitBin string, commits []string, first *nativeWalkError, mergeInput io.Writer, ch chan<- *sources.Chunk) error {
	ordinals, _ := nativeOrdinals(commits, nil)
	args := s.nativeShardLogArgs()
	render := func(ids []string) error {
		return s.runNativeLogProcess(ctx, repo, gitBin, args, strings.Join(ids, "\n")+"\n", mergeInput, ch, nil, ordinals)
	}
	var failures []engine.ScanFailure
	rest, stopped := commits, first
	for isolated := 0; len(rest) > 0; {
		if stopped == nil {
			err := render(rest)
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			if err == nil || isCoverageOnly(err) {
				failures = appendCoverage(failures, err)
				break
			}
			if !errors.As(err, &stopped) {
				// git exited before naming a commit, so the first one is suspect.
				stopped = &nativeWalkError{commit: rest[0], err: err}
			}
		}
		at := slices.Index(rest, stopped.commit)
		if at < 0 {
			return stopped
		}
		if isolated++; isolated > maxIsolatedCommits {
			return fmt.Errorf("git: more than %d commits failed: %w", maxIsolatedCommits, stopped)
		}
		for _, failure := range stopped.coverage {
			// The suspect is rendered again below and reports its own gaps.
			if commit, ok := s.failureCommit(failure); !ok || commit != stopped.commit {
				failures = append(failures, failure)
			}
		}
		err := render(rest[at : at+1])
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		switch {
		case err == nil || isCoverageOnly(err):
			failures = appendCoverage(failures, err)
		default:
			stage := "tree-diff"
			var walkErr *nativeWalkError
			if errors.As(err, &walkErr) && walkErr.stage != "" {
				stage = walkErr.stage
			}
			failures = append(failures, engine.ScanFailure{
				Kind:   engine.FailureSource,
				Source: fmt.Sprintf("%s@%s:%s", s.repoAbs, stopped.commit, stage),
				Err:    err,
			})
		}
		rest, stopped = rest[at+1:], nil
	}
	return degradedFromFailures(failures)
}

func appendCoverage(failures []engine.ScanFailure, err error) []engine.ScanFailure {
	if degraded, ok := err.(*engine.DegradedError); ok {
		return append(failures, degraded.Failures...)
	}
	return failures
}

func degradedFromFailures(failures []engine.ScanFailure) error {
	if len(failures) == 0 {
		return nil
	}
	counts := map[engine.FailureKind]int{}
	for _, failure := range failures {
		counts[failure.Kind]++
	}
	return &engine.DegradedError{Total: len(failures), Counts: counts, Failures: failures}
}

// flattenCoverage merges an error tree made only of fully itemized coverage
// errors. ok is false when any part is fatal or omits failures.
func flattenCoverage(err error) (failures []engine.ScanFailure, ok bool) {
	if err == nil {
		return nil, true
	}
	if degraded, isDegraded := err.(*engine.DegradedError); isDegraded {
		return degraded.Failures, degraded.Total == len(degraded.Failures)
	}
	joined, isJoined := err.(interface{ Unwrap() []error })
	if !isJoined {
		return nil, false
	}
	for _, child := range joined.Unwrap() {
		part, complete := flattenCoverage(child)
		if !complete {
			return nil, false
		}
		failures = append(failures, part...)
	}
	return failures, true
}

func (s *Source) failureCommit(failure engine.ScanFailure) (string, bool) {
	rest, ok := strings.CutPrefix(failure.Source, s.repoAbs+"@")
	if !ok || len(rest) < 41 || rest[40] != ':' {
		return "", false
	}
	if _, err := hex.DecodeString(rest[:40]); err != nil {
		return "", false
	}
	return rest[:40], true
}

// FailedCommits returns the commits a later run must scan again after Chunks
// returned err. Failures matched by accepted need no retry. ok is false when a
// failure cannot be pinned to a commit: the checkpoint must then stay behind.
func (s *Source) FailedCommits(err error, accepted func(error) bool) (commits []string, ok bool) {
	failures, ok := flattenCoverage(err)
	if !ok {
		return nil, false
	}
	seen := map[string]bool{}
	for _, failure := range failures {
		if accepted != nil && accepted(failure.Err) {
			continue
		}
		commit, attributed := s.failureCommit(failure)
		if !attributed {
			return nil, false
		}
		if !seen[commit] {
			seen[commit] = true
			commits = append(commits, commit)
		}
	}
	return commits, true
}

// existingRetryCommits drops retry commits the repository no longer contains.
func (s *Source) existingRetryCommits(repo *gogit.Repository) []string {
	var commits []string
	for _, id := range s.retryCommits {
		if _, err := repo.CommitObject(plumbing.NewHash(id)); errors.Is(err, plumbing.ErrObjectNotFound) {
			termsafe.Fprintf(os.Stderr, "git: retry commit %s no longer exists, dropped\n", id)
			continue
		}
		commits = append(commits, id)
	}
	return commits
}

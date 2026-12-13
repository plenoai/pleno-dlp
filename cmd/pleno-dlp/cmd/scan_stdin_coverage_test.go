package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/plenoai/pleno-dlp/pkg/engine"
	"github.com/plenoai/pleno-dlp/pkg/sources"
	"github.com/plenoai/pleno-dlp/pkg/sources/stdin"
)

func TestScanStdin_CoverageExitCode(test *testing.T) {
	const clean = "ordinary input\n"
	const finding = "aws_access_key=" + fixtureAWSKey + "\n"
	for _, tc := range []struct {
		name, input, gate             string
		limit, wantCode, wantFindings int
		quiet                         bool
	}{
		{name: "under limit", input: clean, limit: len(clean) + 1},
		{name: "exactly at limit", input: clean, limit: len(clean)},
		{name: "finding beyond limit", input: clean + finding, limit: len(clean), wantCode: 2},
		{name: "below gate", input: finding + clean, limit: len(finding), gate: "critical", wantCode: 2, wantFindings: 1},
		{name: "at gate", input: finding + clean, limit: len(finding), wantCode: 1, wantFindings: 1},
		{name: "quiet", input: clean + finding, limit: len(clean), wantCode: 2, quiet: true},
	} {
		test.Run(tc.name, func(test *testing.T) {
			args := []string{"--max-bytes", strconv.Itoa(tc.limit)}
			if tc.gate != "" {
				args = append(args, "--fail-on", tc.gate)
			}
			if tc.quiet {
				args = append(args, "--quiet")
			}
			out, stderr := runStdinCoverageCLI(test, test.TempDir(), tc.input, tc.wantCode, args...)
			var findings []hookFinding
			if err := json.Unmarshal(out, &findings); err != nil || len(findings) != tc.wantFindings {
				test.Fatalf("want %d JSON findings, got %s with error %v", tc.wantFindings, out, err)
			}
			if strings.Contains(stderr, "trailing data was not scanned") != (len(tc.input) > tc.limit) {
				test.Errorf("unexpected truncation warning state: %s", stderr)
			}
			summary := fmt.Sprintf("scanned 1 chunk(s), %d byte(s), %d finding(s)", min(tc.limit, len(tc.input)), tc.wantFindings)
			if tc.quiet && strings.Contains(stderr, " chunk(s), ") || !tc.quiet && !strings.Contains(stderr, summary) {
				test.Errorf("unexpected scan summary: %s", stderr)
			}
			if strings.Contains(stderr, "scan coverage incomplete") != (tc.wantCode == 2) {
				test.Errorf("unexpected coverage error state: %s", stderr)
			}
		})
	}
}

func TestScanStdin_TruncationRetriesDespiteLegacyCheckpoint(test *testing.T) {
	const prefix = "ordinary input\n"
	dir := test.TempDir()
	stateFile := filepath.Join(dir, "state.json")
	args := []string{"--max-bytes", strconv.Itoa(len(prefix)), "--incremental", "--incremental-state", stateFile}
	runStdinCoverageCLI(test, dir, prefix, 0, args...)
	state, err := loadIncrementalState(stateFile)
	if err != nil {
		test.Fatal(err)
	}
	if len(state.Entries) != 1 {
		test.Fatalf("want one incremental entry, got %d", len(state.Entries))
	}
	for key, entry := range state.Entries {
		entry.ResourceFingerprint += ":truncated"
		state.Entries[key] = entry
	}
	if err := saveIncrementalState(stateFile, state); err != nil {
		test.Fatal(err)
	}
	before, err := os.ReadFile(stateFile)
	if err != nil {
		test.Fatal(err)
	}
	for range 2 {
		_, stderr := runStdinCoverageCLI(test, dir, prefix+"unscanned", 2, args...)
		if !strings.Contains(stderr, "scanned 1 chunk(s)") {
			test.Fatalf("truncated prefix should be rescanned: %s", stderr)
		}
	}
	after, err := os.ReadFile(stateFile)
	if err != nil {
		test.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		test.Fatal("truncated scan changed its incremental checkpoint")
	}
}

func runStdinCoverageCLI(test *testing.T, dir, input string, wantCode int, args ...string) ([]byte, string) {
	test.Helper()
	args = append([]string{"scan", "stdin", "--no-verify", "--format", "json", "--include-detectors", "aws"}, args...)
	cmd := exec.CommandContext(test.Context(), hooksGitTestBinary, args...)
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(input)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			test.Fatal(err)
		}
	}
	if code := cmd.ProcessState.ExitCode(); code != wantCode {
		test.Fatalf("exit = %d, want %d; stdout: %s; stderr: %s", code, wantCode, out.String(), stderr.String())
	}
	return out.Bytes(), stderr.String()
}

type stdinCoverageTestSource struct {
	stdin.Source
	afterChunks func(error) error
}

func (source *stdinCoverageTestSource) Chunks(ctx context.Context, ch chan<- *sources.Chunk) error {
	return source.afterChunks(source.Source.Chunks(ctx, ch))
}

func TestScanStdin_TruncationPreservesOtherErrors(test *testing.T) {
	const finding = "aws_access_key=" + fixtureAWSKey + "\n"
	sourceErr := errors.New("simulated source failure")
	for _, tc := range []struct {
		name       string
		after      func(context.CancelFunc, error) error
		wantErr    error
		wantOutput bool
	}{
		{
			name: "context canceled after reading",
			after: func(cancel context.CancelFunc, err error) error {
				cancel()
				return err
			},
			wantErr: context.Canceled,
		},
		{
			name: "wrapped compound error with a finding",
			after: func(_ context.CancelFunc, err error) error {
				return fmt.Errorf("source: %w", errors.Join(err, sourceErr))
			},
			wantErr:    sourceErr,
			wantOutput: true,
		},
		{
			name: "coverage gap with a finding",
			after: func(_ context.CancelFunc, err error) error {
				return errors.Join(err, &engine.DegradedError{
					Total:    1,
					Counts:   map[engine.FailureKind]int{engine.FailureSource: 1},
					Failures: []engine.ScanFailure{{Kind: engine.FailureSource, Err: sourceErr}},
				})
			},
			wantErr:    sourceErr,
			wantOutput: true,
		},
	} {
		test.Run(tc.name, func(test *testing.T) {
			resetCommandFlags(test)
			test.Chdir(test.TempDir())
			scanOpts.noVerify = true
			scanOpts.format = "json"
			scanOpts.includeDetectors = []string{"aws"}
			ctx, cancel := context.WithCancel(test.Context())
			defer cancel()
			src := &stdinCoverageTestSource{afterChunks: func(err error) error { return tc.after(cancel, err) }}
			src.SetReader(strings.NewReader(finding + "unscanned"))
			config := fmt.Appendf(nil, `{"max_bytes":%d}`, len(finding))
			var out, stderr bytes.Buffer
			cmd := &cobra.Command{}
			cmd.SetContext(ctx)
			cmd.SetOut(&out)
			cmd.SetErr(&stderr)
			err := runScanCommon(cmd, src, config, "stdin")
			if !errors.Is(err, tc.wantErr) || !stdin.IsTruncationError(err) || IsFindingsError(err) {
				test.Fatalf("want truncation and %v, got %v", tc.wantErr, err)
			}
			if tc.wantOutput {
				var findings []hookFinding
				if err := json.Unmarshal(out.Bytes(), &findings); err != nil || len(findings) != 1 {
					test.Fatalf("want one JSON finding, got %s with error %v", out.String(), err)
				}
			}
			if !strings.Contains(stderr.String(), "trailing data was not scanned") {
				test.Errorf("missing truncation warning: %s", stderr.String())
			}
		})
	}
}

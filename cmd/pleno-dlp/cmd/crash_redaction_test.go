package cmd

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/plenoai/pleno-dlp/pkg/telemetry/crash"
)

func TestHandleCrashUsesReportMessage(test *testing.T) {
	const address = "sample@example.invalid"
	for _, scenario := range []struct {
		name      string
		message   string
		want      string
		saveFails bool
	}{
		{name: "redacted", message: "invalid address " + address, want: "invalid address [EMAIL]"},
		{name: "harmless", message: "unexpected state", want: "unexpected state"},
		{name: "path", message: "open /srv/quill/Ledger Final.txt: permission denied", want: "open [PATH]: permission denied"},
		{name: "windows path, write failure", message: `load C:\Users\Quill Files\帳簿.txt failed`, want: "load [PATH] failed", saveFails: true},
		{name: "write failure", message: "invalid address " + address, want: "invalid address [EMAIL]", saveFails: true},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			previousPath := crashReportPath
			test.Cleanup(func() { crashReportPath = previousPath })
			directory := test.TempDir()
			crashReportPath = filepath.Join(directory, "crash.json")
			if scenario.saveFails {
				crashReportPath = directory
			}

			err := handleCrash(errors.New(scenario.message))
			wantError := "internal error: " + scenario.want
			if err == nil || err.Error() != wantError {
				test.Errorf("handleCrash returned %v, want %q", err, wantError)
			}
			if scenario.saveFails {
				return
			}

			data, err := os.ReadFile(crashReportPath)
			if err != nil {
				test.Fatal(err)
			}
			var report crash.Report
			if err := json.Unmarshal(data, &report); err != nil {
				test.Fatal(err)
			}
			if want := "panic: " + scenario.want; report.Message != want {
				test.Errorf("saved report message = %q, want %q", report.Message, want)
			}
		})
	}
}

func TestHandleCrashRepanicsWithoutReport(test *testing.T) {
	previousPath := crashReportPath
	test.Cleanup(func() { crashReportPath = previousPath })
	crashReportPath = ""
	panicValue := errors.New("unexpected state")
	defer func() {
		if recovered := recover(); recovered != panicValue {
			test.Errorf("recovered %v, want original panic value %v", recovered, panicValue)
		}
	}()
	handleCrash(panicValue)
}

// TestCrashCLIPanicOutputHidesBuildPaths runs the unmodified CLI, built
// without -trimpath, so its frames carry this checkout's location. The save
// destination is the operator's own and may appear in the write notice only.
func TestCrashCLIPanicOutputHidesBuildPaths(test *testing.T) {
	_, source, _, _ := runtime.Caller(0)
	checkout := strings.TrimSuffix(filepath.ToSlash(source), "/cmd/pleno-dlp/cmd/crash_redaction_test.go")
	for _, scenario := range []struct {
		name            string
		explicit, fails bool
		notice          string
	}{
		{"explicit", true, false, "pleno-dlp: crash report written to "},
		{"explicit write failure", true, true, "pleno-dlp: crash-report: write "},
		{"default", false, false, "pleno-dlp crashed; report saved to "},
		{"default write failure", false, true, "pleno-dlp crashed; crash report not saved: "},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			root := test.TempDir()
			destination := filepath.Join(root, "quill dir")
			report := filepath.Join(destination, "crash", crash.LastFile)
			args := []string{"telemetry", "crash-test"}
			if scenario.explicit {
				report = filepath.Join(destination, "crash.json")
				args = append([]string{"--crash-report", report}, args...)
			}
			if scenario.fails {
				blocked := filepath.Join(destination, "crash")
				if scenario.explicit {
					blocked = report
				}
				// A directory blocks the explicit file; a file blocks the spool.
				if err := os.MkdirAll(destination, 0o700); err != nil {
					test.Fatal(err)
				}
				var err error
				if scenario.explicit {
					err = os.Mkdir(blocked, 0o700)
				} else {
					err = os.WriteFile(blocked, nil, 0o600)
				}
				if err != nil {
					test.Fatal(err)
				}
			}
			command := exec.Command(hooksGitTestBinary, args...)
			command.Env = append(os.Environ(), "PLENO_DLP_TELEMETRY_DIR="+destination, "PLENO_DLP_CRASH_REPORTS=0")
			var stdout, stderr strings.Builder
			command.Stdout, command.Stderr = &stdout, &stderr
			_ = command.Run()
			if code := command.ProcessState.ExitCode(); code != 2 || stdout.Len() != 0 {
				test.Errorf("exit = %d, stdout = %q; want 2 and no stdout", code, stdout.String())
			}
			notice, rest, _ := strings.Cut(stderr.String(), "\n")
			if !strings.HasPrefix(notice, scenario.notice) {
				test.Errorf("notice = %q, want prefix %q", notice, scenario.notice)
			}
			if !strings.Contains(rest, "pleno-dlp telemetry crash-test") {
				test.Errorf("stderr lost the panic message: %q", rest)
			}
			saved, err := os.ReadFile(report)
			if scenario.fails != (err != nil) {
				test.Errorf("reading the report: %v, want failure %v", err, scenario.fails)
			}
			leaks := []string{root, "quill"}
			if filepath.IsAbs(source) {
				leaks = append(leaks, checkout)
			}
			for _, leak := range leaks {
				if strings.Contains(rest, leak) || strings.Contains(string(saved), leak) {
					test.Errorf("%q appears outside the write notice:\n%s\n%s", leak, rest, saved)
				}
			}
			if !scenario.fails {
				info, err := os.Stat(report)
				if err != nil {
					test.Fatal(err)
				}
				if info.Mode().Perm() != 0o600 {
					test.Errorf("report mode = %v, want 0600", info.Mode().Perm())
				}
			}
		})
	}
}

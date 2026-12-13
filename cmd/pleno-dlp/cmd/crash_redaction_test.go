package cmd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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

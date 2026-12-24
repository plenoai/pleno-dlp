package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
	"github.com/plenoai/pleno-dlp/pkg/telemetry/crash"
)

func runOfflineScan(t *testing.T, input string, exitCode int, args ...string) []byte {
	t.Helper()
	work := t.TempDir()
	cmd := exec.CommandContext(t.Context(), hooksGitTestBinary, append([]string{"scan", "--no-verify", "--fail-on=any"}, args...)...)
	cmd.Dir = work
	cmd.Env = []string{"PATH=" + work, "HOME=" + work, "XDG_CONFIG_HOME=" + work, "XDG_CACHE_HOME=" + work}
	cmd.Stdin = strings.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != exitCode || strings.Contains(stderr.String(), "continuing without PII") {
		t.Fatalf("scan %v: %v; stderr: %s", args, err, stderr.String())
	}
	if !utf8.Valid(output) || !utf8.Valid(stderr.Bytes()) {
		t.Fatal("scan emitted invalid UTF-8")
	}
	for _, value := range []string{"佐藤愛", "李明", "Mo Li", "mli+prod@example.test", "090-1234-5678"} {
		if bytes.Contains(output, []byte(value)) || strings.Contains(stderr.String(), value) {
			t.Fatal("scan leaked a complete PII value")
		}
	}
	return output
}

type builtinRecord struct {
	Detector string            `json:"detector"`
	Redacted string            `json:"redacted"`
	Extra    map[string]string `json:"extra_data"`
	Start    int               `json:"start"`
	End      int               `json:"end"`
}

func TestBuiltinCLIOptInAndSecrets(t *testing.T) {
	input := "氏名：佐藤愛 / Name: Mo Li / email: mli+prod@example.test / 電話: 090-1234-5678\nAWS_ACCESS_KEY_ID=" + fixtureAWSKey
	for _, test := range []struct {
		args         []string
		secrets, pii int
	}{
		{nil, 1, 0},
		{[]string{"--pii-engine=off"}, 1, 0},
		{[]string{"--pii-engine", "builtin", "--pii-engine-cmd", "not-installed", "--pii-engine-language", "ja"}, 1, 4},
		{[]string{"--pii-engine=BUILTIN", "--include-detectors=PIIAnonymize"}, 0, 4},
		{[]string{"--pii-engine=builtin", "--exclude-detectors=PIIAnonymize"}, 1, 0},
	} {
		output := runOfflineScan(t, input, 1, append(test.args, "--format=json", "stdin")...)
		var records []builtinRecord
		if err := json.Unmarshal(output, &records); err != nil {
			t.Fatal(err)
		}
		secrets, pii := 0, 0
		for _, record := range records {
			switch record.Detector {
			case "AWS":
				secrets++
			case "PIIAnonymize":
				pii++
				if record.Extra["finding_class"] != "pii" || record.Extra["engine"] != "builtin" || record.Redacted != "***" ||
					record.Extra["start"] != strconv.Itoa(record.Start) || record.Extra["end"] != strconv.Itoa(record.End) {
					t.Fatalf("unexpected builtin metadata: %+v", record)
				}
				kinds := map[string]string{"佐藤愛": "PERSON", "Mo Li": "PERSON", "mli+prod@example.test": "EMAIL_ADDRESS", "090-1234-5678": "PHONE_NUMBER"}
				if want := kinds[input[record.Start:record.End]]; want == "" || record.Extra["pii_kind"] != want {
					t.Fatalf("wrong span or kind: %+v", record)
				}
			default:
				t.Fatalf("unexpected detector %q", record.Detector)
			}
		}
		if secrets != test.secrets || pii != test.pii {
			t.Errorf("%v: %d secrets, %d PII", test.args, secrets, pii)
		}
	}
}

func TestBuiltinCLIRepeatedSpans(t *testing.T) {
	for _, filler := range []string{"", strings.Repeat("ordinary line without contact data\n", 19000)} {
		input := "李明\n氏名: 李明\n" + filler + "氏名: 李明\n"
		source := []string{"stdin"}
		if filler != "" {
			path := filepath.Join(t.TempDir(), "large.txt")
			if err := os.WriteFile(path, []byte(input), 0600); err != nil {
				t.Fatal(err)
			}
			source = []string{"filesystem", path}
		}
		args := []string{"--pii-engine=builtin", "--no-dedup", "--include-detectors=PIIAnonymize", "--format=json"}
		output := runOfflineScan(t, input, 1, append(args, source...)...)
		var records []builtinRecord
		if err := json.Unmarshal(output, &records); err != nil || len(records) != 2 {
			t.Fatalf("repeated names: %v, %s", err, output)
		}
		want := []int{len("李明\n氏名: "), strings.LastIndex(input, "李明")}
		for index, record := range records {
			if record.Start != want[index] || record.End != record.Start+len("李明") || record.Extra["start"] != strconv.Itoa(record.Start) {
				t.Errorf("input bytes=%d, expected offset %d, got %+v", len(input), want[index], record)
			}
		}
	}
}

func TestBuiltinCLISARIFAndNegative(t *testing.T) {
	output := runOfflineScan(t, "氏名: 李明", 1, "--pii-engine=builtin", "--format=sarif", "stdin")
	var log struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ShortDescription struct{ Text string }
						Properties       struct{ Tags []string }
					}
				}
			}
			Results []struct {
				RuleID     string
				Message    struct{ Text string }
				Properties map[string]any
			}
		}
	}
	if err := json.Unmarshal(output, &log); err != nil || len(log.Runs) != 1 || len(log.Runs[0].Results) != 1 || len(log.Runs[0].Tool.Driver.Rules) != 1 {
		t.Fatalf("invalid SARIF: %v, %s", err, output)
	}
	result := log.Runs[0].Results[0]
	rule := log.Runs[0].Tool.Driver.Rules[0]
	if result.RuleID != "PIIAnonymize" || result.Properties["engine"] != "builtin" || result.Properties["pii_kind"] != "PERSON" ||
		result.Properties["finding_class"] != "pii" || result.Message.Text != "***" || !strings.Contains(rule.ShortDescription.Text, "builtin") ||
		!slices.Contains(rule.Properties.Tags, "pii") || slices.Contains(rule.Properties.Tags, "secret") {
		t.Fatalf("incorrect SARIF: %s", output)
	}
	negative := "氏名: 未設定 / マイナンバー: 123456789012 / SSN: 000-12-3456 / card: 4111 1111 1111 1112 / Name: Build Server"
	output = runOfflineScan(t, negative, 0, "--pii-engine=builtin", "--format=json", "stdin")
	if string(bytes.TrimSpace(output)) != "[]" {
		t.Fatalf("unexpected negative results: %s", output)
	}
}

func TestBuiltinScanDoesNotPublishGlobals(t *testing.T) {
	resetCommandFlags(t)
	before := detectors.All()
	selected, err := filterDetectors(before, []string{"PIIAnonymize"}, nil)
	if err != nil || len(selected) != 1 {
		t.Fatalf("filter: %v, %v", selected, err)
	}
	scanOpts.piiEngine = "builtin"
	stop, err := startPIIEngine(t.Context(), scanCmd, io.Discard, selected)
	if err != nil || stop != nil {
		t.Fatalf("builtin must not publish a supervisor: %v", err)
	}
	scanOpts.piiEngine = "off"
	off, err := filterDetectors(detectors.All(), []string{"PIIAnonymize"}, nil)
	if err != nil || len(off) != 1 || len(detectors.All()) != len(before) {
		t.Fatal("registry changed")
	}
	if _, err := startPIIEngine(t.Context(), scanCmd, io.Discard, off); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		detector detectors.Detector
		want     int
	}{{selected[0], 1}, {off[0], 0}} {
		got, err := test.detector.FromData(t.Context(), false, []byte("氏名: 李明"))
		if err != nil || len(got) != test.want {
			t.Fatalf("scanner isolation: %v, %v", got, err)
		}
	}
	pass, stop, err := startFeedbackPII(t.Context(), feedbackCmd, io.Discard, "builtin")
	if pass == nil || stop != nil || err != nil {
		t.Fatalf("feedback builtin: %v", err)
	}
	redactor := crash.Redactor{PII: pass}
	if got := redactor.Redact("氏名: 李明"); got != "氏名: [PII:PERSON]" {
		t.Fatalf("feedback redaction: %q", got)
	}
}

func TestBuiltinCLIAdjacentSharedFieldKeepsHighGate(t *testing.T) {
	for _, field := range []string{"共有先: 総務部", "共通連絡先: 桐島葉月", "窓口: 担当者"} {
		row := "氏名: 桐島葉月 " + field + " 電話: 090-4821-0101\n"
		// The gate depends on three findings of different kinds in one file.
		output := runOfflineScan(t, row+"担当者: 瀬川透子\n", 1, "--pii-engine=builtin", "--fail-on=high", "--format=json", "stdin")
		if strings.Contains(string(output), "桐島") {
			t.Fatal("scan leaked a name")
		}
	}
}

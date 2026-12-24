package cmd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestJWTOccurrencesReachPolicySeparately(t *testing.T) {
	encode := base64.RawURLEncoding.EncodeToString
	token := func(subject string) string {
		return encode([]byte(`{"alg":"HS256"}`)) + "." + encode([]byte(`{"sub":"`+subject+`"}`)) + "." + encode([]byte("offline-signature"))
	}
	repeated, other := token("sample-one"), token("sample-two")
	filler := strings.Repeat("ordinary line without credentials\n", 40)
	for _, padding := range []int{0, 1, 500} {
		gap := strings.Repeat(filler, padding)
		input := "a=" + repeated + " # pleno-dlp:allow\n" + gap + "b=" + repeated + "\nc=" + other + "\n" + gap + "d=" + repeated + "\n"
		want := []int{strings.Index(input, "b=") + 2, strings.Index(input, "c=") + 2, strings.Index(input, "d=") + 2}
		path := filepath.Join(t.TempDir(), "sample.txt")
		if err := os.WriteFile(path, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		for _, mode := range [][]string{nil, {"--no-dedup"}} {
			args := append([]string{"scan", "filesystem", path, "--no-verify", "--fail-on=any", "--include-detectors=JWT", "--format=json"}, mode...)
			command := exec.CommandContext(t.Context(), hooksGitTestBinary, args...)
			var stderr bytes.Buffer
			command.Stderr = &stderr
			output, _ := command.Output()
			if command.ProcessState.ExitCode() != 1 || !strings.Contains(stderr.String(), "inline-allow: suppressed 1 finding(s)") {
				t.Fatalf("padding %d %v: exit %d, %s", padding, mode, command.ProcessState.ExitCode(), stderr.String())
			}
			var records []builtinRecord
			if err := json.Unmarshal(output, &records); err != nil {
				t.Fatal(err)
			}
			var starts []int
			for _, record := range records {
				starts = append(starts, record.Start)
				if value := input[record.Start:record.End]; value != repeated && value != other {
					t.Errorf("span [%d,%d) does not hold a token", record.Start, record.End)
				}
			}
			slices.Sort(starts)
			if !slices.Equal(starts, want) {
				t.Errorf("padding %d %v: findings at %v, want %v", padding, mode, starts, want)
			}
			if bytes.Contains(output, []byte(repeated)) || bytes.Contains(output, []byte(other)) {
				t.Error("output shows a complete token")
			}
		}
	}
}

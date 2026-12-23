package crash

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Labels are trusted only as schema properties. Text inside a value that looks
// like a label, a JSON property or a path stays untrusted free text.
func TestLocalReportKeepsSchemaLabelsApartFromFreeText(t *testing.T) {
	const slashLabel = "owner: " + crashNameEN + " /contact: Indigo Vale"
	cases := []struct{ name, value, want string }{
		{"slash label", slashLabel, "owner: [PII:PERSON] [PATH]: [PII:PERSON]"},
		{"real path in the same shape", "open /contact: denied", "open [PATH]: denied"},
		{"schema name as a path", "open /message: denied", "open [PATH]: denied"},
		{"forged property", `","command":"/srv/forged","x":"`, `","command":"[PATH]","x":"`},
		{"unix path", "open /srv/quill/ledger.db: denied", "open [PATH]: denied"},
		{"windows path", `open C:\Users\quill\ledger.db: denied`, "open [PATH]: denied"},
		{"personal information", "phone: 202-555-0146; mail: fixture@example.test", "phone: [PII:PHONE_NUMBER]; mail: [EMAIL]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := Build(KindCrash, "panic: "+tc.value, tc.value,
				Meta{Command: "scan filesystem", Flags: []string{"format"}},
				NewRedactor(envFunc(nil), nil), time.Now())
			path := filepath.Join(t.TempDir(), "crash.json")
			if err := WriteFile(path, report); err != nil {
				t.Fatal(err)
			}
			saved, raw, err := ReadReport(path)
			if err != nil {
				t.Fatal(err)
			}
			if saved.Message != "panic: "+tc.want || saved.Stack != tc.want {
				t.Errorf("message = %q, stack = %q, want value %q", saved.Message, saved.Stack, tc.want)
			}
			if saved.Command != "scan filesystem" || !slices.Equal(saved.Flags, []string{"format"}) {
				t.Errorf("command = %q, flags = %q", saved.Command, saved.Flags)
			}
			var properties map[string]json.RawMessage
			if err := json.Unmarshal(raw, &properties); err != nil {
				t.Fatal(err)
			}
			names := make([]string, 0, len(properties))
			for name := range properties {
				names = append(names, name)
			}
			slices.Sort(names)
			if !slices.Equal(names, AllowedFields()) {
				t.Errorf("properties = %q, want %q", names, AllowedFields())
			}
			for _, leak := range []string{crashNameEN, "Indigo Vale", "quill", "/srv/", "202-555-0146", "fixture@"} {
				if strings.Contains(string(raw), leak) {
					t.Errorf("saved report contains %q", leak)
				}
			}
		})
	}
}

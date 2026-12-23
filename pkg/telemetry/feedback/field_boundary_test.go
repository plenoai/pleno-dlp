package feedback

import (
	"strings"
	"testing"
	"time"

	"github.com/plenoai/pleno-dlp/pkg/telemetry/crash"
)

func TestSpooledFeedbackTreatsLabelsInMessageAsFreeText(t *testing.T) {
	red := crash.NewRedactor(envFunc(nil), nil)
	report := Build(`owner: Kestrel Quill /contact: Indigo Vale; "command":"/srv/forged"; open C:\Users\quill\ledger.db`,
		crash.Meta{Command: "feedback", Flags: []string{"stdin"}}, red, time.Now())
	path, err := Spool(t.TempDir(), report)
	if err != nil {
		t.Fatal(err)
	}
	saved, raw, err := ReadReport(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := `owner: [PII:PERSON] [PATH]: [PII:PERSON]; "command":"[PATH]"; open [PATH]`; saved.Message != want {
		t.Errorf("message = %q, want %q", saved.Message, want)
	}
	if saved.Command != "feedback" || strings.Join(saved.Flags, " ") != "stdin" {
		t.Errorf("command = %q, flags = %q", saved.Command, saved.Flags)
	}
	for _, leak := range []string{"Kestrel", "Indigo", "forged", "ledger"} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("saved report contains %q", leak)
		}
	}
}

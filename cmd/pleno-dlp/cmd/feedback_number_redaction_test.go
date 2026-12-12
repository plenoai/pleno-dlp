package cmd

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/plenoai/pleno-dlp/pkg/telemetry/feedback"
)

func TestFeedbackBuiltinSpoolMasksSensitiveNumbersUnderIdentifierLabels(test *testing.T) {
	dir := isolateFeedback(test, map[string]string{})
	feedbackStartPII = startFeedbackPII
	swapTTY(test, ttyFile(test, "n\n"))
	feedbackCmd.SetIn(strings.NewReader("order_id: 4111\x001111\x001111\x001111; invoice number: 219-54-6780; 商品番号：１２３４－５６７８－９０１８"))
	want := "order_id: [PII:CREDIT_CARD]; invoice number: [PII:US_SSN]; 商品番号：[PII:JP_MY_NUMBER]"
	out, err := runRoot(test, "feedback", "--pii-engine=builtin", "--stdin")
	if err != nil || !strings.Contains(out, "not sent") || !strings.Contains(out, want) {
		test.Fatalf("feedback preview = %q, error = %v", out, err)
	}
	saved, _, err := feedback.ReadReport(filepath.Join(dir, "feedback", feedback.LastFile))
	if err != nil {
		test.Fatal(err)
	}
	if saved.Message != want {
		test.Errorf("spooled message = %q, want %q", saved.Message, want)
	}
}

func TestFeedbackBuiltinSpoolUsesFailClosedSourceSpans(test *testing.T) {
	const message = "project: Kestrel Quill; repro /contact: Kestrel Quill /氏名: 星杜澄葉; file: /var/tmp/fixture.log"
	for _, testCase := range []struct {
		name, want string
		expired    bool
	}{
		{name: "spans", want: "project: Kestrel Quill; repro [PATH]: [PII:PERSON] [PATH]: [PII:PERSON]; file: [PATH]"},
		{name: "deadline", want: "[PII:UNAVAILABLE]", expired: true},
	} {
		test.Run(testCase.name, func(test *testing.T) {
			dir := isolateFeedback(test, map[string]string{})
			swapTTY(test, ttyFile(test, "n\n"))
			if testCase.expired {
				ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
				previous := feedbackCmd.Context()
				feedbackCmd.SetContext(ctx)
				test.Cleanup(func() {
					cancel()
					feedbackCmd.SetContext(previous)
				})
			}
			out, err := runRoot(test, "feedback", "--pii-engine=builtin", message)
			if err != nil || !strings.Contains(out, "not sent") || !strings.Contains(out, testCase.want) {
				test.Fatalf("feedback preview = %q, error = %v", out, err)
			}
			saved, _, err := feedback.ReadReport(filepath.Join(dir, "feedback", feedback.LastFile))
			if err != nil {
				test.Fatal(err)
			}
			if saved.Message != testCase.want {
				test.Errorf("spooled message = %q, want %q", saved.Message, testCase.want)
			}
		})
	}
}

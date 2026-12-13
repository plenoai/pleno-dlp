package playground

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf16"
)

// The credential-shaped fixtures are assembled at run time so the source
// holds no contiguous token.
var (
	slackToken = "xoxb-" + "2847561093847-4958271630495-" + "kT9vQ2mXw7LpZr4NsB8dHc3F"
	stripeKey  = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dcQ9xLm2Vb"
)

func TestScanLocatesSecretsAndPII(t *testing.T) {
	text := "担当: 山田太郎 😀\nslack: " + slackToken + "\nmail taro.yamada@example.co.jp\nstripe " + stripeKey + "\n"
	result, err := Scan(context.Background(), text)
	if err != nil {
		t.Fatal(err)
	}
	units := utf16.Encode([]rune(text))
	slice := func(span Span) string { return string(utf16.Decode(units[span.Start:span.End])) }

	want := map[string]string{
		"SlackBotToken": slackToken,
		"Stripe":        stripeKey,
		"EMAIL_ADDRESS": "taro.yamada@example.co.jp",
	}
	last := 0
	for _, span := range result.Spans {
		if span.Start < last || span.End <= span.Start || span.End > len(units) {
			t.Fatalf("span %+v is out of order or out of range", span)
		}
		last = span.End
		if text, ok := want[span.Label]; ok {
			if got := slice(span); got != text {
				t.Errorf("%s span covers %q, want %q", span.Label, got, text)
			}
			delete(want, span.Label)
		}
	}
	for label := range want {
		t.Errorf("no span for %s", label)
	}

	lines := map[string]int{}
	for _, secret := range result.Secrets {
		lines[secret.Detector] = secret.Line
	}
	if lines["SlackBotToken"] != 2 || lines["Stripe"] != 4 {
		t.Errorf("secret lines = %v, want SlackBotToken on 2 and Stripe on 4", lines)
	}
	for _, finding := range result.PII {
		if finding.EntityType == "EMAIL_ADDRESS" && finding.Line != 3 {
			t.Errorf("email line = %d, want 3", finding.Line)
		}
	}
}

func TestScanResultCarriesNoPlaintext(t *testing.T) {
	result, err := Scan(context.Background(), "slack: "+slackToken+"\nstripe "+stripeKey+"\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Secrets) == 0 {
		t.Fatal("expected secret findings")
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{slackToken, stripeKey} {
		if strings.Contains(string(encoded), secret) {
			t.Errorf("result JSON contains a plaintext secret")
		}
	}
}

func TestScanEmptyAndOversized(t *testing.T) {
	result, err := Scan(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(result)
	if string(encoded) != `{"secrets":[],"pii":[],"spans":[]}` {
		t.Errorf("empty scan = %s, want empty arrays rather than null", encoded)
	}
	if _, err := Scan(context.Background(), strings.Repeat("a", MaxInputBytes+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("oversized input error = %v, want ErrTooLarge", err)
	}
}

func TestDescribe(t *testing.T) {
	if info := Describe(); info.Detectors == 0 || info.APIVersion == "" {
		t.Errorf("Describe() = %+v, want a detector count and an API version", info)
	}
}

// The playground sample pairs the documented AWS example key ID with its
// secret key; both halves must be highlighted.
func TestScanHighlightsBothHalvesOfAnAWSPair(t *testing.T) {
	keyID := "AKIA" + "IOSFODNN7EXAMPLE"
	secretKey := "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
	text := "aws_access_key_id = " + keyID + "\naws_secret_access_key = " + secretKey + "\n"
	result, err := Scan(context.Background(), text)
	if err != nil {
		t.Fatal(err)
	}
	units := utf16.Encode([]rune(text))
	covered := map[string]bool{}
	for _, span := range result.Spans {
		if span.Kind == KindSecret {
			covered[string(utf16.Decode(units[span.Start:span.End]))] = true
		}
	}
	if !covered[keyID] || !covered[secretKey] {
		t.Fatalf("secret spans = %v, want both %q and %q", covered, keyID, secretKey)
	}
}

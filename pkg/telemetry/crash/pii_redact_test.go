package crash

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
)

const sampleFeedback = `scan of the 山田太郎 monorepo at Acme Holdings OOMs after 2 GB;
contact alice@example.com, config at /Users/alice/work/.pleno-dlp.yaml,
token ***REDACTED*** leaked in logs.`

const (
	crashNameJA = "星杜澄葉"
	crashNameEN = "Kestrel Quill"
)

func TestNewRedactorUsesBuiltinPII(test *testing.T) {
	red := NewRedactor(envFunc(nil), nil)
	cases := []struct{ name, input, want string }{
		{"names", "panic: owner: " + crashNameEN + "\x00; 氏名：" + crashNameJA + "。", "panic: owner: [PII:PERSON] ; 氏名：[PII:PERSON]。"},
		{"span", "project: " + crashNameEN + "; contact: " + crashNameEN, "project: " + crashNameEN + "; contact: [PII:PERSON]"},
		{"slash_fields", "owner: " + crashNameEN + " /氏名: " + crashNameJA + " /contact: Indigo Vale; file: /var/tmp/fixture.log", "owner: [PII:PERSON] [PATH]: [PII:PERSON] [PATH]: [PII:PERSON]; file: [PATH]"},
		{"slash_partial", "trace /contact：Indigo Vale; file: /var/tmp/fixture.log", "trace [PATH][PII:PERSON]; file: [PATH]"},
		{"contact", "panic: phone: 202-555-0146; mail: fixture@example.test", "panic: phone: [PII:PHONE_NUMBER]; mail: [EMAIL]"},
		{"address_en", "panic: address: 48 Fictional Lane", "panic: address: [PII:ADDRESS]"},
		{"address_ja", "panic: 住所：宙庭県ひかり市雫台7丁目8番地9号", "panic: 住所：[PII:ADDRESS]"},
		{"frames", sampleStack, (&Redactor{Prefixes: red.Prefixes}).Redact(sampleStack)},
	}
	for _, tc := range cases {
		test.Run(tc.name, func(test *testing.T) {
			test.Parallel()
			got := red.Redact(tc.input)
			if got != tc.want {
				test.Fatalf("Redact(%q) = %q, want %q", tc.input, got, tc.want)
			}
			if again := red.Redact(got); again != got {
				test.Fatalf("redacting again returned %q, want %q", again, got)
			}
		})
	}
}

type externalPIIDetector struct {
	panicDetector
	kind detectors.DetectorType
}

func (external externalPIIDetector) Type() detectors.DetectorType { return external.kind }

func TestNewRedactorKeepsSecretDetectorsAndExcludesScanPII(test *testing.T) {
	dets := []detectors.Detector{
		externalPIIDetector{kind: detectors.PIIAnonymize},
		fakeDetector{secret: "zzkey=example"},
		externalPIIDetector{kind: detectors.PIIOpenAIPF},
	}
	red := NewRedactor(envFunc(nil), func() []detectors.Detector { return dets })
	if len(red.Detectors) != 1 || dets[0].Type() != detectors.PIIAnonymize || dets[2].Type() != detectors.PIIOpenAIPF {
		test.Fatalf("unexpected detector lists: crash %v, supplied %v", red.Detectors, dets)
	}
	if got, want := red.Redact("zzkey=example; owner: "+crashNameEN), "[REDACTED:"+detectors.DetectorType(1).String()+"]; owner: [PII:PERSON]"; got != want {
		test.Fatalf("got %q, want %q", got, want)
	}
}

func TestNewRedactorHonorsExplicitPII(test *testing.T) {
	red := NewRedactor(envFunc(nil), nil)
	red.PII = func(context.Context, string) ([]PIIMatch, error) {
		return []PIIMatch{{Type: "CUSTOM", Text: "fixture"}}, nil
	}
	if got, want := red.Redact("owner: "+crashNameEN+"; fixture"), "owner: "+crashNameEN+"; [PII:CUSTOM]"; got != want {
		test.Fatalf("got %q, want %q", got, want)
	}
}

func TestBuiltinPIITimeoutSuppressesField(test *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if got := scrubBuiltinPII(ctx, redactionText{value: "owner: " + crashNameEN}); got != builtinPIIUnavailable {
		test.Fatalf("expired builtin PII pass returned %q", got)
	}
}

func TestBuiltinPIIPreservesOverlappingSecretRedaction(test *testing.T) {
	secret := crashNameJA + "; zzkey=fixture"
	redactor := NewRedactor(envFunc(nil), func() []detectors.Detector {
		return []detectors.Detector{fakeDetector{secret: secret}}
	})
	input := "owner: " + crashNameEN + " /氏名: " + secret + "; file: /var/tmp/fixture.log"
	want := "owner: [PII:PERSON] [PATH]: [REDACTED:" + detectors.DetectorType(1).String() + "]; file: [PATH]"
	if got := redactor.Redact(input); got != want {
		test.Fatalf("Redact(%q) = %q, want %q", input, got, want)
	}
}

func TestRedactPIIEngineMatches(t *testing.T) {
	var seen string
	r := &Redactor{PII: func(_ context.Context, text string) ([]PIIMatch, error) {
		seen = text
		return []PIIMatch{
			{Type: "person", Text: "山田太郎"},
			{Type: "ORGANIZATION", Text: "Acme Holdings"},
			{Type: "", Text: "Acme"},
			{Type: "PERSON", Text: "  "},
		}, nil
	}}
	got := r.Redact(sampleFeedback)
	for _, leak := range []string{"山田太郎", "Acme", "alice@example.com"} {
		if strings.Contains(got, leak) {
			t.Fatalf("%q survived redaction: %s", leak, got)
		}
	}
	for _, want := range []string{"[PII:PERSON]", "[PII:ORGANIZATION]", "[EMAIL]"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s in %s", want, got)
		}
	}
	if strings.Contains(seen, "alice@example.com") {
		t.Fatalf("engine received unredacted pattern PII: %s", seen)
	}
}

func TestRedactPIIEngineFailureKeepsPatternRedaction(t *testing.T) {
	want := (&Redactor{}).Redact(sampleFeedback)
	for name, f := range map[string]func(context.Context, string) ([]PIIMatch, error){
		"error": func(context.Context, string) ([]PIIMatch, error) { return nil, errors.New("engine down") },
		"panic": func(context.Context, string) ([]PIIMatch, error) { panic("engine bug") },
	} {
		if got := (&Redactor{PII: f}).Redact(sampleFeedback); got != want {
			t.Fatalf("%s: got %q, want %q", name, got, want)
		}
	}
}

// TestAllDetectorPassWithinBudget measures the all-detector pass that
// feedback runs over a typical message and checks it stays well inside
// detectorBudget, so the budget is not silently truncating the scrub.
func TestAllDetectorPassWithinBudget(t *testing.T) {
	r := &Redactor{Detectors: detectors.All()}
	start := time.Now()
	r.Redact(sampleFeedback)
	elapsed := time.Since(start)
	t.Logf("all-detector redaction (%d detectors): %s (budget %s)", len(r.Detectors), elapsed, detectorBudget)
	if elapsed >= detectorBudget {
		t.Fatalf("all-detector pass took %s, at or over its %s budget", elapsed, detectorBudget)
	}
}

func BenchmarkRedactAllDetectors(b *testing.B) {
	r := &Redactor{Detectors: detectors.All()}
	b.ReportAllocs()
	for b.Loop() {
		r.Redact(sampleFeedback)
	}
}

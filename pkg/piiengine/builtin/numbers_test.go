package builtin

import (
	"strings"
	"testing"

	"github.com/plenoai/pleno-dlp/pkg/piiengine"
)

func TestNumberParentheticalAnnotations(test *testing.T) {
	const phone = "617-555-0147"
	const card = "4000-0000-0008-7710"
	const myNumber = "2468-1357-9021"
	const ssn = "621-58-4073"

	engine := New()
	for _, example := range []struct {
		name       string
		prefix     string
		number     string
		annotation string
		kind       string
	}{
		{"phone time and words", "受付：", phone, "(9:30 am onward).", "PHONE_NUMBER"},
		{"phone ordinal", "Call: ", "(617) 555-0147", "(3rd shift)", "PHONE_NUMBER"},
		{"phone time abbreviation", "Call: ", phone, "(9am)", "PHONE_NUMBER"},
		{"fullwidth parentheses", "電話：", "６１７－５５５－０１４７", "（２-hour window）", "PHONE_NUMBER"},
		{"nested card annotation", "Card: ", card, "(2 payments (one pending))", "CREDIT_CARD"},
		{"my number annotation", "個人番号：", myNumber, "(2 copies)", "JP_MY_NUMBER"},
		{"ssn annotation", "SSN: ", ssn, "(1 entry)", "US_SSN"},
		{"card numeric suffix", "Card: ", card, "（２７）", ""},
		{"phone numeric punctuation", "Call: ", phone, "(9:30-11:45)", ""},
		{"phone numeric continuation", "Call: ", phone, "(37)0147", ""},
		{"phone alphabetic separator", "Call: ", phone, "(37x615)", ""},
		{"phone embedded letters", "Call: ", phone, "(37ref615)", ""},
		{"phone numeric code", "Call: ", phone, "(37ref_615)", ""},
		{"phone unclosed annotation", "Call: ", phone, "(3rd shift", ""},
		{"phone multiline annotation", "Call: ", phone, "(3rd\nshift)", ""},
		{"identifier field", "id=", card, "(2 payments)", ""},
	} {
		test.Run(example.name, func(caseTest *testing.T) {
			check := func(test *testing.T, start int, findings []piiengine.Finding, err error) {
				test.Helper()
				if err != nil {
					test.Fatal(err)
				}
				if example.kind == "" {
					if len(findings) != 0 {
						test.Fatalf("got %+v, want no findings", findings)
					}
					return
				}
				end := start + len(example.number)
				if len(findings) != 1 || findings[0].EntityType != example.kind ||
					findings[0].Start != start || findings[0].End != end || findings[0].Text != example.number {
					test.Fatalf("got %+v, want %s %q at bytes [%d,%d)", findings, example.kind, example.number, start, end)
				}
			}
			input := example.prefix + example.number + example.annotation
			caseTest.Run("text", func(unit *testing.T) {
				findings, err := engine.Analyze(unit.Context(), input, "")
				check(unit, len(example.prefix), findings, err)
			})
			caseTest.Run("reader", func(stream *testing.T) {
				padding := strings.Repeat("x", windowSize-len(example.prefix)-len(example.number)-1) + "\n"
				input := padding + input
				reader := &boundedReader{reader: strings.NewReader(input)}
				findings, err := engine.AnalyzeReader(stream.Context(), reader, int64(len(input)))
				check(stream, len(padding)+len(example.prefix), findings, err)
			})
		})
	}
}

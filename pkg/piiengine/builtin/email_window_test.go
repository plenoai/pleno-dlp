package builtin

import (
	"strings"
	"testing"
)

func TestEmailWindowContext(test *testing.T) {
	const primary = "request=weekly@example.invalid"
	const secondary = "observer@example.invalid"
	const fragment = "piece@example.invalid"
	const standalone = "independent@example.invalid"
	const label = "配送ルート："
	const opening = `＜"`
	longPath := strings.Repeat("segment/", 490)
	longLocal := strings.Repeat("pending ", 490)
	for _, example := range []struct {
		name   string
		input  string
		anchor string
		want   []string
	}{
		{
			name:   "URL query value after a long path",
			input:  label + "https://route.invalid/" + longPath + "?reviewer=" + primary + "&observer=" + secondary + "。",
			anchor: primary,
			want:   []string{primary, secondary},
		},
		{
			name:   "URL query value after an address crossing the boundary",
			input:  label + "//route.invalid/" + longPath + "?to=" + secondary + "&reviewer=" + primary + "。",
			anchor: secondary,
			want:   []string{secondary, primary},
		},
		{
			name:   "URL origin outside the context limit",
			input:  label + "https://route.invalid/" + strings.Repeat("q", contextSize) + "?reviewer=" + primary + "。 " + standalone,
			anchor: primary,
			want:   []string{primary, standalone},
		},
		{
			name:   "unclosed mailbox with distant opening",
			input:  label + opening + longLocal + fragment + "、　" + standalone + "＞",
			anchor: fragment,
			want:   []string{standalone},
		},
		{
			name:   "unclosed mailbox with an address at the opening",
			input:  label + opening + fragment + " " + longLocal + "； to=" + standalone + "＞",
			anchor: fragment,
			want:   []string{standalone},
		},
		{
			name:   "unclosed mailbox with an escaped quote",
			input:  label + opening + longLocal + `\"` + fragment + " <" + standalone + "＞",
			anchor: fragment,
			want:   []string{standalone},
		},
		{
			name:   "long quoted prose with no angle delimiter",
			input:  label + `"` + longLocal + standalone,
			anchor: standalone,
			want:   []string{standalone},
		},
		{
			name:   "closing quote in forward context",
			input:  label + opening + longLocal + standalone + " " + longLocal + `"@invalid..test＞`,
			anchor: standalone,
			want:   []string{standalone},
		},
	} {
		test.Run(example.name, func(caseTest *testing.T) {
			anchor := strings.Index(example.input, example.anchor)
			at := strings.IndexByte(example.anchor, '@')
			for _, split := range []int{len(label) - 1, anchor - 1, anchor, anchor + at, anchor + at + 1} {
				padding := strings.Repeat("q", windowSize-split-1) + "\n"
				input := padding + example.input
				reader := &boundedReader{reader: strings.NewReader(input)}
				findings, err := New().AnalyzeReader(caseTest.Context(), reader, int64(len(input)))
				if err != nil || len(findings) != len(example.want) || reader.next != int64(len(input)) {
					caseTest.Errorf("split %d: got %v, %v after reading %d bytes, want %v", split, findings, err, reader.next, example.want)
					continue
				}
				for index, raw := range example.want {
					start := len(padding) + strings.Index(example.input, raw)
					end := start + len(raw)
					finding := findings[index]
					if finding.EntityType != "EMAIL_ADDRESS" || finding.Text != raw || finding.Start != start || finding.End != end {
						caseTest.Errorf("split %d: got %+v, want %q at bytes [%d,%d)", split, finding, raw, start, end)
					}
				}
			}
		})
	}
}

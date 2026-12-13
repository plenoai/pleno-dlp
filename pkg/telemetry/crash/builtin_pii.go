package crash

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/plenoai/pleno-dlp/pkg/piiengine/builtin"
)

const (
	builtinPIIBudget          = time.Second
	builtinPIIUnavailableKind = "UNAVAILABLE"
	builtinPIIUnavailable     = "[PII:" + builtinPIIUnavailableKind + "]"
)

type piiSpan struct {
	start, end int
	kind       string
}

func scrubBuiltinPII(ctx context.Context, field redactionText) (out string) {
	ctx, cancel := context.WithTimeout(ctx, builtinPIIBudget)
	defer cancel()
	defer func() {
		if recover() != nil || ctx.Err() != nil {
			out = builtinPIIUnavailable
		}
	}()
	if ctx.Err() != nil {
		return builtinPIIUnavailable
	}
	text := strings.ReplaceAll(field.value, "\x00", " ")
	spans, ok := findBuiltinPIISpans(ctx, text)
	if !ok {
		return builtinPIIUnavailable
	}
	if field.offsets != nil {
		sourceSpans, ok := findBuiltinPIISpans(ctx, strings.ReplaceAll(field.source, "\x00", " "))
		if !ok {
			return builtinPIIUnavailable
		}
		spans = append(spans, field.project(sourceSpans)...)
		slices.SortStableFunc(spans, comparePIISpans)
	}
	if len(spans) == 0 {
		return text
	}
	var redacted strings.Builder
	cursor := 0
	for _, span := range spans {
		if span.start >= cursor {
			redacted.WriteString(text[cursor:span.start])
			redacted.WriteString("[PII:" + span.kind + "]")
		}
		cursor = max(cursor, span.end)
	}
	redacted.WriteString(text[cursor:])
	return redacted.String()
}

func findBuiltinPIISpans(ctx context.Context, text string) ([]piiSpan, bool) {
	findings, err := builtin.New().AnalyzeForRedaction(ctx, text)
	if err != nil || ctx.Err() != nil {
		return nil, false
	}
	spans := make([]piiSpan, 0, len(findings))
	for _, finding := range findings {
		if finding.Start < 0 || finding.End <= finding.Start || finding.End > len(text) {
			return nil, false
		}
		spans = append(spans, piiSpan{finding.Start, finding.End, finding.EntityType})
	}
	slices.SortStableFunc(spans, comparePIISpans)
	return spans, true
}

func comparePIISpans(first, second piiSpan) int {
	return cmp.Compare(first.start, second.start)
}

func BuiltinPIIMatches(ctx context.Context, text string) (matches []PIIMatch, err error) {
	ctx, cancel := context.WithTimeout(ctx, builtinPIIBudget)
	defer cancel()
	defer func() {
		if recover() != nil || ctx.Err() != nil {
			matches = []PIIMatch{{Type: builtinPIIUnavailableKind, Text: text}}
		}
	}()
	spans, ok := findBuiltinPIISpans(ctx, text)
	if !ok {
		return []PIIMatch{{Type: builtinPIIUnavailableKind, Text: text}}, nil
	}
	matches = make([]PIIMatch, 0, len(spans))
	for _, span := range spans {
		matches = append(matches, PIIMatch{Type: span.kind, Text: text[span.start:span.end]})
	}
	return matches, nil
}

type redactionText struct {
	value   string
	source  string
	offsets []int
}

func (field *redactionText) replacePattern(pattern *regexp.Regexp, replacement func(string) string) {
	if field.offsets == nil {
		field.value = pattern.ReplaceAllStringFunc(field.value, replacement)
		return
	}
	field.replace(pattern.FindAllStringIndex(field.value, -1), replacement)
}

func (field *redactionText) replaceLiteral(literal, replacement string) {
	if field.offsets == nil {
		field.value = strings.ReplaceAll(field.value, literal, replacement)
		return
	}
	var matches [][]int
	for cursor := 0; cursor < len(field.value); {
		offset := strings.Index(field.value[cursor:], literal)
		if offset < 0 {
			break
		}
		start := cursor + offset
		cursor = start + len(literal)
		matches = append(matches, []int{start, cursor})
	}
	field.replace(matches, func(string) string { return replacement })
}

func (field *redactionText) replace(matches [][]int, replacement func(string) string) {
	if len(matches) == 0 {
		return
	}
	var out strings.Builder
	out.Grow(len(field.value))
	var offsets []int
	if field.offsets != nil {
		offsets = make([]int, 0, len(field.offsets))
	}
	cursor := 0
	for _, match := range matches {
		start, end := match[0], match[1]
		source := field.value[start:end]
		replaced := replacement(source)
		out.WriteString(field.value[cursor:start])
		out.WriteString(replaced)
		if offsets != nil && source == replaced {
			offsets = append(offsets, field.offsets[cursor:end]...)
		} else if offsets != nil {
			offsets = append(offsets, field.offsets[cursor:start]...)
			for range len(replaced) {
				offsets = append(offsets, -1)
			}
		}
		cursor = end
	}
	out.WriteString(field.value[cursor:])
	field.value = out.String()
	if offsets != nil {
		field.offsets = append(offsets, field.offsets[cursor:]...)
	}
}

func (field redactionText) project(spans []piiSpan) []piiSpan {
	var projected []piiSpan
	cursor := 0
	for _, span := range spans {
		for cursor < len(field.offsets) && field.offsets[cursor] < span.start {
			cursor++
		}
		for cursor < len(field.offsets) && field.offsets[cursor] < span.end {
			if field.offsets[cursor] < 0 {
				cursor++
				continue
			}
			start := cursor
			for cursor < len(field.offsets) && field.offsets[cursor] >= 0 && field.offsets[cursor] < span.end {
				cursor++
			}
			projected = append(projected, piiSpan{start, cursor, span.kind})
		}
	}
	return projected
}

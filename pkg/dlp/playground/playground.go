// Package playground scans one in-memory text for secrets and PII and maps
// each finding to a span of the input. It backs the browser playground
// (cmd/pleno-dlp-wasm) and is cgo-free so the same code is unit-tested
// natively. It carries no compatibility promise.
//
// Scans never verify: a browser build could otherwise send candidate
// credentials to providers from the visitor's machine.
package playground

import (
	"context"
	"errors"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/plenoai/pleno-dlp/pkg/dlp"
	"github.com/plenoai/pleno-dlp/pkg/piiengine/builtin"
)

// MaxInputBytes bounds one scan so a paste cannot stall the tab.
const MaxInputBytes = 1 << 20

// ErrTooLarge means the input exceeds MaxInputBytes.
var ErrTooLarge = errors.New("playground: input exceeds 1 MiB")

// Span kinds.
const (
	KindSecret = "secret"
	KindPII    = "pii"
)

// Span locates one finding in the input. Start and End count UTF-16 code
// units, the unit JavaScript strings index by.
type Span struct {
	Start int    `json:"start"`
	End   int    `json:"end"`
	Kind  string `json:"kind"`
	Label string `json:"label"`
}

// Secret is a redacted secret finding. It never carries the plaintext.
type Secret struct {
	Detector string `json:"detector"`
	Severity string `json:"severity"`
	Redacted string `json:"redacted"`
	Line     int    `json:"line,omitempty"`
}

// PII is one personal-data finding from the built-in engine.
type PII struct {
	EntityType string  `json:"entity_type"`
	Line       int     `json:"line"`
	Score      float64 `json:"score"`
}

// Result is the outcome of one scan.
type Result struct {
	Secrets []Secret `json:"secrets"`
	PII     []PII    `json:"pii"`
	Spans   []Span   `json:"spans"`
}

// Info describes the scanner build.
type Info struct {
	APIVersion string `json:"api_version"`
	Detectors  int    `json:"detectors"`
}

// Describe reports the embedded API version and detector count.
func Describe() Info {
	return Info{APIVersion: dlp.APIVersion, Detectors: len(dlp.Detectors())}
}

type byteSpan struct {
	start, end int
	kind       string
	label      string
}

// Scan runs the full secret detector set and the built-in PII engine over
// text, offline.
func Scan(ctx context.Context, text string) (Result, error) {
	result := Result{Secrets: []Secret{}, PII: []PII{}, Spans: []Span{}}
	if len(text) > MaxInputBytes {
		return result, ErrTooLarge
	}
	// Raw is requested only to locate each secret in the input; it is not
	// copied into the result.
	secrets, err := dlp.ScanBytes(ctx, []byte(text), dlp.ScanOptions{IncludeRaw: true})
	if err != nil {
		return result, err
	}
	lines := lineStarts(text)
	var spans []byteSpan
	for _, finding := range secrets {
		secret := Secret{
			Detector: finding.Detector,
			Severity: finding.Severity,
			Redacted: finding.Redacted,
			Line:     finding.Line,
		}
		if start, ok := locate(text, finding.Raw, finding.Line, lines); ok {
			spans = append(spans, byteSpan{start, start + len(finding.Raw), KindSecret, finding.Detector})
			// In-memory scans report no line, so derive it from the match.
			secret.Line = sort.SearchInts(lines, start+1)
		}
		// Paired credentials (an AWS key ID with its secret key) carry the
		// second half in RawV2. Composite RawV2 values that never appear
		// verbatim yield no span.
		if finding.RawV2 != "" && finding.RawV2 != finding.Raw && !strings.Contains(finding.RawV2, finding.Raw) {
			if start, ok := locate(text, finding.RawV2, secret.Line, lines); ok {
				spans = append(spans, byteSpan{start, start + len(finding.RawV2), KindSecret, finding.Detector})
			}
		}
		result.Secrets = append(result.Secrets, secret)
	}
	people, err := builtin.New().Analyze(ctx, text, "")
	if err != nil {
		return result, err
	}
	for _, finding := range people {
		if finding.Start < 0 || finding.End <= finding.Start || finding.End > len(text) {
			continue
		}
		result.PII = append(result.PII, PII{
			EntityType: finding.EntityType,
			Line:       sort.SearchInts(lines, finding.Start+1),
			Score:      finding.Score,
		})
		spans = append(spans, byteSpan{finding.Start, finding.End, KindPII, finding.EntityType})
	}
	result.Spans = toUTF16(text, spans)
	return result, nil
}

// lineStarts returns the byte offset at which each line begins.
func lineStarts(text string) []int {
	starts := []int{0}
	for i := 0; i < len(text); i++ {
		if text[i] == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

// locate finds raw at or after the reported line, falling back to the first
// occurrence anywhere. Secrets recovered by a decoder do not appear verbatim
// and yield no span.
func locate(text, raw string, line int, lines []int) (int, bool) {
	if raw == "" {
		return 0, false
	}
	if line >= 1 && line <= len(lines) {
		from := lines[line-1]
		if at := strings.Index(text[from:], raw); at >= 0 {
			return from + at, true
		}
	}
	at := strings.Index(text, raw)
	return at, at >= 0
}

// toUTF16 orders spans, drops any that overlap an earlier one, and converts
// byte offsets to UTF-16 code units in a single pass over text.
func toUTF16(text string, spans []byteSpan) []Span {
	sort.SliceStable(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end > spans[j].end
	})
	out := make([]Span, 0, len(spans))
	offset, units := 0, 0
	advance := func(target int) int {
		for offset < target {
			r, size := utf8.DecodeRuneInString(text[offset:])
			offset += size
			units++
			if r > 0xFFFF {
				units++
			}
		}
		return units
	}
	for _, span := range spans {
		if span.start < offset {
			continue
		}
		start := advance(span.start)
		out = append(out, Span{Start: start, End: advance(span.end), Kind: span.kind, Label: span.label})
	}
	return out
}

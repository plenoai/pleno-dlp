package anonymize

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
	"github.com/plenoai/pleno-dlp/pkg/piiengine"
	piie "github.com/plenoai/pleno-dlp/pkg/piiengine/anonymize"
)

type Analyzer = piiengine.Analyzer
type Finding = piiengine.Finding

var fetchAnalyzer = productionAnalyzer

func productionAnalyzer() Analyzer {
	sup := piie.Default()
	if sup == nil {
		return nil
	}
	return sup
}

// detectorLanguage is the language hint passed to the supervisor.
// Empty string defers to the supervisor's configured language
// (set by --pii-engine-language), which respects the user's intent
// and avoids forcing Japanese NER on English-language scans.
const detectorLanguage = ""

// Scanner satisfies detectors.Detector. It deliberately does NOT
// implement detectors.Verifier — PII is not a credential; there is no
// upstream API to confirm validity and no "rotate" action to take on
// a true positive.
type Scanner struct {
	engine   string
	analyzer Analyzer
}

func New(engine string, analyzer Analyzer) Scanner {
	return Scanner{engine: engine, analyzer: analyzer}
}

func (s Scanner) active() Analyzer {
	if s.engine == "" {
		return fetchAnalyzer()
	}
	return s.analyzer
}

func (Scanner) Type() detectors.DetectorType { return detectors.PIIAnonymize }

// keywords satisfies the Detector interface but no longer gates
// dispatch: WantsFullChunk routes every chunk to FromData, where the
// looksBinary guard keeps binary chunks away from the supervisor.
var keywords = []string{"@", "〒", "電話", "住所", "氏名", "-"}

func (Scanner) Keywords() []string { return keywords }

// WantsFullChunk opts out of vicinity-slice dispatch for the same reason
// as openaipf.Scanner: NER finds PII anywhere in prose, not only within
// ±vicinityRadius of a keyword hit.
func (Scanner) WantsFullChunk() bool { return true }

func (s Scanner) FromReader(ctx context.Context, _ bool, r io.ReaderAt, size int64) ([]detectors.Result, error) {
	analyzer := s.active()
	if analyzer == nil || size == 0 {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r == nil || size < 0 || uint64(size) > uint64(^uint(0)>>1) {
		return nil, fmt.Errorf("anonymize: invalid reader size")
	}
	if streaming, ok := analyzer.(piiengine.ReaderAnalyzer); ok {
		findings, err := streaming.AnalyzeReader(ctx, r, size)
		return s.results(ctx, findings, err)
	}
	data := make([]byte, int(size))
	if _, err := io.ReadFull(io.NewSectionReader(r, 0, size), data); err != nil {
		return nil, err
	}
	return s.analyze(ctx, analyzer, data)
}

// FromData runs the chunk through the registered Analyzer and maps
// each returned Finding to a detectors.Result.
//
// Behaviour:
//   - No Analyzer registered (engine off): return (nil, nil) silently.
//     The CLI flag is the user's stated intent and we do not regress to
//     regex-only detection.
//   - Analyzer error: surface it. The engine will log and continue;
//     PII findings for this chunk are skipped.
//   - Empty findings: return (nil, nil).
//   - Non-empty findings: emit one Result per finding. We do not dedup
//     here because the same surface text at different offsets in the
//     same chunk can legitimately be distinct PII; engine-level dedup
//     keys on Raw if needed.
//
// The verify flag is ignored — Scanner is not a Verifier.
func (s Scanner) FromData(ctx context.Context, _ bool, data []byte) ([]detectors.Result, error) {
	analyzer := s.active()
	if analyzer == nil || len(data) == 0 {
		return nil, nil
	}
	return s.analyze(ctx, analyzer, data)
}

func (s Scanner) analyze(ctx context.Context, analyzer Analyzer, data []byte) ([]detectors.Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if looksBinary(data) {
		return nil, nil
	}
	if streaming, ok := analyzer.(piiengine.ReaderAnalyzer); ok {
		findings, err := streaming.AnalyzeReader(ctx, bytes.NewReader(data), int64(len(data)))
		return s.results(ctx, findings, err)
	}
	findings, err := analyzer.Analyze(ctx, string(data), detectorLanguage)
	return s.results(ctx, findings, err)
}

func (s Scanner) results(ctx context.Context, findings []Finding, err error) ([]detectors.Result, error) {
	if err != nil {
		return nil, err
	}
	if len(findings) == 0 {
		return nil, ctx.Err()
	}
	engine := s.engine
	if engine == "" {
		engine = "anonymize"
	}
	out := make([]detectors.Result, 0, len(findings))
	for _, f := range findings {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		extra := map[string]string{
			"finding_class": "pii",
			"engine":        engine,
			"pii_kind":      f.EntityType,
			"score":         strconv.FormatFloat(f.Score, 'f', 2, 64),
		}
		display := "***"
		if engine == "builtin" {
			extra["start"] = strconv.Itoa(f.Start)
			extra["end"] = strconv.Itoa(f.End)
		} else {
			display = redact(f.EntityType, f.Text)
		}
		out = append(out, detectors.Result{
			DetectorType: detectors.PIIAnonymize,
			Raw:          []byte(f.Text),
			Redacted:     display,
			ExtraData:    extra,
		})
	}
	return detectors.SafeResults(out), nil
}

// redact returns a safe-to-display rendering of a finding. EMAIL_ADDRESS
// preserves the domain so triage can spot duplicates without exposing
// the local-part (the same shape the retired piiemail detector used).
// All other entity kinds keep first and last character with the middle
// replaced by "***" — enough to distinguish two findings without
// leaking the PII itself. Strings shorter than 3 characters pass
// through unchanged because there is nothing meaningful to mask.
func redact(kind, raw string) string {
	if len(raw) < 3 {
		return raw
	}
	if !utf8.ValidString(raw) || utf8.RuneCountInString(raw) < 3 {
		return "***"
	}
	first, _ := utf8.DecodeRuneInString(raw)
	last, _ := utf8.DecodeLastRuneInString(raw)
	if kind == "EMAIL_ADDRESS" {
		at := strings.IndexByte(raw, '@')
		if at > 0 && utf8.RuneCountInString(raw[:at]) > 1 {
			return string(first) + "***" + raw[at:]
		}
	}
	return string(first) + "***" + string(last)
}

// looksBinary mirrors the sources' NUL-sniff heuristic; see
// openaipf.looksBinary for why full-chunk dispatch needs it.
func looksBinary(b []byte) bool {
	n := len(b)
	if n > 512 {
		n = 512
	}
	return bytes.IndexByte(b[:n], 0x00) >= 0
}

func init() {
	detectors.Register(Scanner{})
}

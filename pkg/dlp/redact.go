package dlp

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/plenoai/pleno-dlp/pkg/engine"
	"github.com/plenoai/pleno-dlp/pkg/piiengine/builtin"
	"github.com/plenoai/pleno-dlp/pkg/sources"
)

// ErrRedact means Redact or RedactJSON could not finish a complete pass. The
// returned result is empty: a caller must not fall back to its own input.
var ErrRedact = errors.New("dlp: redaction incomplete")

// piiTypes lists the entity types RedactOptions.PIITypes accepts.
var piiTypes = []string{"ADDRESS", "CREDIT_CARD", "EMAIL_ADDRESS", "JP_MY_NUMBER", "PERSON", "PHONE_NUMBER", "US_SSN"}

// RedactOptions configures Redact and RedactJSON. The zero value redacts
// secrets with the full detector set.
type RedactOptions struct {
	// Detectors restricts secret detection to these detector names, as
	// ScanOptions.Detectors does. Empty means all detectors.
	Detectors []string `json:"detectors,omitempty"`
	// PIITypes also redacts personal data of these entity types with the
	// built-in offline rules (docs/pii-detection.md). Empty means none; the
	// single entry "*" means every type.
	PIITypes []string `json:"pii_types,omitempty"`
}

// Redaction counts the replacements made for one detector or entity type.
type Redaction struct {
	// Kind is "secret" or "pii".
	Kind string `json:"kind"`
	// Label is the detector name or PII entity type that also appears in
	// the replacement text, or "Unlocated" for text removed because a
	// finding in it could not be traced to exact bytes.
	Label string `json:"label"`
	Count int    `json:"count"`
}

// RedactResult is the redacted text and what was replaced. It never carries
// a detected value.
type RedactResult struct {
	Text       string      `json:"text"`
	Redactions []Redaction `json:"redactions"`
}

// Redact returns text with every detected value replaced by
// "[REDACTED:<label>]". It is offline: nothing is verified.
//
// Every occurrence of a detected value is replaced, including one inside an
// encoded run (base64, hex, percent or Unicode escapes) and both halves of a
// credential pair. Inline allow pragmas in the text are ignored, because the
// author of the text is not necessarily the caller. Redact scans again until
// a pass finds nothing new. When it cannot complete, it returns an error
// matching ErrRedact and no text.
//
// Detection is heuristic; an unchanged text is not proof that it holds no
// secret.
func Redact(ctx context.Context, text string, opts RedactOptions) (RedactResult, error) {
	covers, err := findCovers(ctx, text, opts)
	if err != nil {
		return RedactResult{}, err
	}
	counts := map[Redaction]int{}
	out := replace(text, 0, covers, counts)
	return RedactResult{Text: out, Redactions: summarize(counts)}, nil
}

// RedactJSON is Redact for one JSON document. Object keys, strings and
// numbers are scanned together, unescaped and with their key as context, and
// each is redacted in place, so the output is valid compact JSON of the same
// shape in the same key order. A redacted number becomes a string.
func RedactJSON(ctx context.Context, document []byte, opts RedactOptions) (RedactResult, error) {
	doc, err := parseLeaves(document)
	if err != nil {
		return RedactResult{}, err
	}
	covers, err := findCovers(ctx, doc.text.String(), opts)
	if err != nil {
		return RedactResult{}, err
	}
	counts := map[Redaction]int{}
	out := doc.render(covers, counts)
	return RedactResult{Text: out, Redactions: summarize(counts)}, nil
}

const (
	kindSecret     = "secret"
	kindPII        = "pii"
	labelUnlocated = "Unlocated"
	// maxRedactPasses bounds the rescans. A second pass is normally the last;
	// detectors that report one match per window need more.
	maxRedactPasses = 64
	// minRepeatedValue is the shortest value replaced wherever it recurs.
	// Shorter ones (a user name in a pair) are replaced where detected only.
	minRepeatedValue = 8
	maskByte         = '*'
)

type cover struct {
	start, end int
	kind       string
	label      string
}

type redactSink struct {
	mu       sync.Mutex
	findings []engine.Finding
}

func (s *redactSink) Emit(f engine.Finding) {
	s.mu.Lock()
	s.findings = append(s.findings, f)
	s.mu.Unlock()
}

func (s *redactSink) Close() error { return nil }

// findCovers returns disjoint sorted ranges of text to replace. Each pass
// overwrites what it found with same-length filler, so offsets stay valid
// and the next pass sees only what is left.
func findCovers(ctx context.Context, text string, opts RedactOptions) (covers []cover, err error) {
	defer func() {
		if r := recover(); r != nil {
			// The panic value may quote the input; name its type only.
			covers, err = nil, fmt.Errorf("%w: panic %T", ErrRedact, r)
		}
	}()
	dets, err := selectDetectors(opts.Detectors)
	if err != nil {
		return nil, err
	}
	wantPII, err := selectPII(opts.PIITypes)
	if err != nil {
		return nil, err
	}
	if text == "" {
		return nil, nil
	}
	// A NUL makes scanners treat a buffer as binary.
	masked := bytes.ReplaceAll([]byte(text), []byte{0}, []byte{' '})
	sink := &redactSink{}
	eng := engine.NewWithDetectors(dets, engine.Options{NoVerify: true, NoArchiveExtraction: true}, sink)
	scan := func(data []byte) ([]cover, error) {
		sink.findings = nil
		chunk := &sources.Chunk{SourceType: sources.SourceUnknown, SourceName: "dlp", Data: data}
		if _, err := eng.RunWithStats(ctx, &bytesSource{chunk: chunk}); err != nil {
			return nil, incomplete(ctx, "scan")
		}
		var found []cover
		for _, f := range sink.findings {
			found = append(found, locateSecret(data, f)...)
		}
		if len(wantPII) == 0 {
			return found, nil
		}
		people, err := builtin.New().AnalyzeForRedaction(ctx, string(data))
		if err != nil {
			return nil, incomplete(ctx, "pii scan")
		}
		for _, p := range people {
			if wantPII[p.EntityType] {
				found = append(found, cover{p.Start, p.End, kindPII, p.EntityType})
			}
		}
		return found, nil
	}
	for range maxRedactPasses {
		found, err := scan(masked)
		if err != nil {
			return nil, err
		}
		// The engine decodes percent escapes only in runs dense enough to be
		// deliberate encoding. A URL usually escapes a byte here and there.
		if decoded, offsets := unescapePercent(masked); decoded != nil {
			extra, err := scan(decoded)
			if err != nil {
				return nil, err
			}
			for _, c := range extra {
				c.start, c.end = offsets[c.start], offsets[c.end]
				found = append(found, c)
			}
		}
		fresh := false
		next := bytes.Clone(masked)
		for _, c := range found {
			for i := c.start; i < c.end; i++ {
				if next[i] != '\n' && next[i] != maskByte {
					next[i], fresh = maskByte, true
				}
			}
		}
		if !fresh {
			return merge(text, covers), nil
		}
		covers = append(covers, found...)
		masked = next
	}
	return nil, fmt.Errorf("%w: findings remain after %d passes", ErrRedact, maxRedactPasses)
}

// incomplete reports a failed stage without the underlying error, which may
// quote the input.
func incomplete(ctx context.Context, stage string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %s: %w", ErrRedact, stage, err)
	}
	return fmt.Errorf("%w: %s failed", ErrRedact, stage)
}

func selectPII(names []string) (map[string]bool, error) {
	out := map[string]bool{}
	for _, name := range names {
		switch {
		case name == "*" && len(names) == 1:
			for _, t := range piiTypes {
				out[t] = true
			}
		case slices.Contains(piiTypes, name):
			out[name] = true
		default:
			return nil, fmt.Errorf("dlp: unknown PII type %q", name)
		}
	}
	return out, nil
}

// locateSecret returns every range of data that holds part of f's secret. A
// value that cannot be found costs its line, or all of data without a line.
func locateSecret(data []byte, f engine.Finding) []cover {
	label := f.Result.DetectorType.String()
	var out []cover
	// A match that stops inside a word is a length-limited pattern on a
	// longer token; the remainder is part of the secret.
	add := func(start, end int) {
		start, end = widen(data, start, end, isWordByte)
		out = append(out, cover{start, end, kindSecret, label})
	}
	anchor := -1
	if f.RawSpan != nil && f.RawSpan[0] >= 0 && f.RawSpan[1] > f.RawSpan[0] && f.RawSpan[1] <= len(data) {
		start, end := f.RawSpan[0], f.RawSpan[1]
		anchor = start
		switch f.Result.ExtraData["decoded_from"] {
		case "base64", "hex":
			// The rest of the run decodes to the text around the secret,
			// often its other half.
			add(widen(data, start, end, isRunByte))
			return out
		}
		add(start, end)
	}
	mark := func(value []byte) bool {
		if len(value) == 0 {
			return true
		}
		n := len(out)
		for from := 0; ; {
			i := bytes.Index(data[from:], value)
			if i < 0 {
				return len(out) > n
			}
			add(from+i, from+i+len(value))
			if len(value) < minRepeatedValue {
				return true
			}
			from += i + len(value)
		}
	}
	complete := mark(f.Result.Raw) || anchor >= 0
	if v2 := f.Result.RawV2; !bytes.Equal(v2, f.Result.Raw) && !mark(v2) {
		// A composite such as id:secret never appears verbatim.
		rest, ok := bytes.CutPrefix(v2, f.Result.Raw)
		if ok {
			rest = bytes.TrimLeft(rest, ":")
		}
		if !ok || !mark(rest) {
			for _, part := range bytes.FieldsFunc(v2, func(r rune) bool { return r == ':' || r == '|' || r == '\n' }) {
				complete = mark(part) && complete
			}
		}
	}
	if !complete {
		start, end := 0, len(data)
		if anchor >= 0 {
			start = bytes.LastIndexByte(data[:anchor], '\n') + 1
			if i := bytes.IndexByte(data[anchor:], '\n'); i >= 0 {
				end = anchor + i
			}
		}
		out = []cover{{start, end, kindSecret, labelUnlocated}}
	}
	return out
}

// unescapePercent decodes every %XX of data and returns, for each decoded
// offset including the end, where it starts in data. It returns nil when
// data has no escape. A decoded NUL becomes a space.
func unescapePercent(data []byte) ([]byte, []int) {
	escape := func(i int) bool {
		return data[i] == '%' && i+2 < len(data) && isHexDigit(data[i+1]) && isHexDigit(data[i+2])
	}
	first := bytes.IndexByte(data, '%')
	for first >= 0 && !escape(first) {
		next := bytes.IndexByte(data[first+1:], '%')
		if next < 0 {
			return nil, nil
		}
		first += 1 + next
	}
	if first < 0 {
		return nil, nil
	}
	decoded, offsets := make([]byte, 0, len(data)), make([]int, 0, len(data)+1)
	for i := 0; i < len(data); i++ {
		offsets = append(offsets, i)
		if !escape(i) {
			b := data[i]
			if b == '+' {
				b = ' ' // form encoding; the undecoded scan covers a literal plus
			}
			decoded = append(decoded, b)
			continue
		}
		var b [1]byte
		_, _ = hex.Decode(b[:], data[i+1:i+3]) // both digits were checked
		if b[0] == 0 {
			b[0] = ' '
		}
		decoded = append(decoded, b[0])
		i += 2
	}
	return decoded, append(offsets, len(data))
}

func isHexDigit(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'A' && b <= 'F' || b >= 'a' && b <= 'f'
}

// widen extends [start, end) over the adjacent bytes that in accepts, when
// the byte at that edge is accepted too.
func widen(data []byte, start, end int, in func(byte) bool) (int, int) {
	for start > 0 && in(data[start]) && in(data[start-1]) {
		start--
	}
	for end < len(data) && in(data[end-1]) && in(data[end]) {
		end++
	}
	return start, end
}

func isWordByte(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b == '-' || b == '_'
}

func isRunByte(b byte) bool {
	return isWordByte(b) || b == '+' || b == '/' || b == '='
}

// merge joins overlapping ranges, keeping the label of the first one, and
// widens each to whole UTF-8 characters.
func merge(text string, covers []cover) []cover {
	sort.SliceStable(covers, func(i, j int) bool {
		if covers[i].start != covers[j].start {
			return covers[i].start < covers[j].start
		}
		return covers[i].end > covers[j].end
	})
	var out []cover
	for _, c := range covers {
		for c.start > 0 && !utf8.RuneStart(text[c.start]) {
			c.start--
		}
		for c.end < len(text) && !utf8.RuneStart(text[c.end]) {
			c.end++
		}
		if n := len(out); n > 0 && c.start < out[n-1].end {
			out[n-1].end = max(out[n-1].end, c.end)
			continue
		}
		out = append(out, c)
	}
	return out
}

// replace rewrites text, which begins at offset origin of the scanned
// buffer, and drops the ranges of covers that end before or start after it.
func replace(text string, origin int, covers []cover, counts map[Redaction]int) string {
	i := sort.Search(len(covers), func(i int) bool { return covers[i].end > origin })
	if i == len(covers) || covers[i].start >= origin+len(text) {
		return text
	}
	var out strings.Builder
	cursor := 0
	for ; i < len(covers) && covers[i].start < origin+len(text); i++ {
		c := covers[i]
		out.WriteString(text[cursor:max(cursor, c.start-origin)])
		out.WriteString("[REDACTED:" + c.label + "]")
		counts[Redaction{Kind: c.kind, Label: c.label}]++
		cursor = min(c.end-origin, len(text))
	}
	out.WriteString(text[cursor:])
	return out.String()
}

func summarize(counts map[Redaction]int) []Redaction {
	out := make([]Redaction, 0, len(counts))
	for r, n := range counts {
		r.Count = n
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind > out[j].Kind
		}
		return out[i].Label < out[j].Label
	})
	return out
}

// leaves is a JSON document flattened to "key: value" lines for scanning,
// with the document's tokens and where each scanned token landed.
type leaves struct {
	text   strings.Builder
	tokens []leafToken
}

type leafToken struct {
	// punct is written as is. Otherwise the token is value, which starts at
	// offset at of the scanned text; at < 0 means it was not scanned.
	punct  string
	value  string
	number bool
	at     int
}

type jsonFrame struct {
	object  bool
	wantKey bool
	n       int
	key     string
}

func parseLeaves(document []byte) (*leaves, error) {
	invalid := func(err error) error {
		// Syntax errors can quote the input; report their type only.
		return fmt.Errorf("%w: invalid JSON (%T)", ErrRedact, err)
	}
	dec := json.NewDecoder(bytes.NewReader(document))
	dec.UseNumber()
	doc := &leaves{}
	stack := []jsonFrame{{}}
	punct := func(s string) { doc.tokens = append(doc.tokens, leafToken{punct: s, at: -1}) }
	for {
		token, err := dec.Token()
		if err == io.EOF {
			if len(stack) != 1 || stack[0].n != 1 {
				return nil, invalid(io.ErrUnexpectedEOF)
			}
			return doc, nil
		}
		if err != nil {
			return nil, invalid(err)
		}
		top := &stack[len(stack)-1]
		if d, ok := token.(json.Delim); ok && (d == '}' || d == ']') {
			punct(d.String())
			stack = stack[:len(stack)-1]
			continue
		}
		if len(stack) == 1 && top.n == 1 {
			return nil, invalid(errors.New("trailing value"))
		}
		if top.object && top.wantKey {
			if top.n > 0 {
				punct(",")
			}
			key := token.(string)
			doc.tokens = append(doc.tokens, leafToken{value: key, at: doc.text.Len()})
			doc.text.WriteString(key + ": ")
			punct(":")
			top.key, top.wantKey = key, false
			top.n++
			continue
		}
		if !top.object && len(stack) > 1 {
			if top.n > 0 {
				punct(",")
				if top.key != "" {
					doc.text.WriteString(top.key + ": ")
				}
			}
			top.n++
		} else if len(stack) == 1 {
			top.n++
		}
		top.wantKey = top.object
		switch v := token.(type) {
		case json.Delim:
			punct(v.String())
			// Elements of an array keep its key as context; the first one
			// follows the key already written.
			frame := jsonFrame{object: v == '{', wantKey: v == '{'}
			if v == '[' {
				frame.key = top.key
			} else {
				doc.text.WriteByte('\n')
			}
			stack = append(stack, frame)
		case string:
			doc.tokens = append(doc.tokens, leafToken{value: v, at: doc.text.Len()})
			doc.text.WriteString(v + "\n")
		case json.Number:
			doc.tokens = append(doc.tokens, leafToken{value: v.String(), number: true, at: doc.text.Len()})
			doc.text.WriteString(v.String() + "\n")
		case bool:
			punct(fmt.Sprint(v))
			doc.text.WriteByte('\n')
		default:
			punct("null")
			doc.text.WriteByte('\n')
		}
	}
}

func (doc *leaves) render(covers []cover, counts map[Redaction]int) string {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	for _, t := range doc.tokens {
		if t.at < 0 {
			out.WriteString(t.punct)
			continue
		}
		value := replace(t.value, t.at, covers, counts)
		if t.number && value == t.value {
			out.WriteString(value)
			continue
		}
		_ = enc.Encode(value) // a string always encodes
		out.Truncate(out.Len() - 1)
	}
	return out.String()
}

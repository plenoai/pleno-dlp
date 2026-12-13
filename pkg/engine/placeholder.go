// IsPlaceholder recognises well-known documentation / template literals so
// they don't get reported as leaked secrets.
//
// Design rationale: docs/placeholder-filter.md
package engine

import (
	"bytes"
	"regexp"
	"sync"
)

func IsPlaceholder(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	value := bytes.TrimSpace(raw)
	if templateValueRE.Match(value) || prefixedTemplateRE.Match(value) {
		return true
	}
	if placeholderRunsRE.Match(raw) {
		return true
	}
	for _, exact := range placeholderExactMatches {
		if bytes.EqualFold(raw, exact) {
			return true
		}
	}
	return false
}

const (
	yourCredential = `your_(?:key|secret|token)(?:_here)?`
	templateWord   = `(?:example|placeholder|redacted)`
)

var templateValueRE = regexp.MustCompile(`(?i)^(?:` +
	`(?:bearer[ \t]+)?(?:<(?:key|secret|token)>|` + yourCredential + `)|` +
	`\$\{` + yourCredential + `\}|\{\{[ \t]*` + yourCredential + `[ \t]*\}\}|` +
	`<` + templateWord + `>|\[` + templateWord + `\]|` +
	templateWord + `(?:[-_](?:api[-_]key|access[-_]key|key|secret|token|password))?` +
	`)$`)

var prefixedTemplateRE = regexp.MustCompile(`^(?:[a-z]+_)+YOUR_(?:KEY|SECRET|TOKEN)_HERE$`)

var placeholderRunsRE = regexp.MustCompile(`(?i)X{8,}|0{10,}`)

// placeholderExactMatches are whole-value (case-insensitive) literal
// matches: short generic template tokens (dummy, test, foo, bar,
// password, changeme) plus a small set of specific, publicly-documented
// example credentials.
var placeholderExactMatches = [][]byte{
	[]byte("dummy"),
	[]byte("test"),
	[]byte("foo"),
	[]byte("bar"),
	[]byte("password"),
	[]byte("changeme"),
	// AWS SDK / CLI documentation's canonical example credential pair —
	// repeated verbatim across every AWS docs page and countless code
	// samples.
	[]byte("akiaiosfodnn7example"),
	[]byte("wjalrxutnfemi/k7mdeng/bpxrficyexamplekey"),
}

type placeholderSink struct {
	inner     Sink
	audit     Sink
	mu        sync.Mutex
	suppCount int64
}

// NewPlaceholderFilter wraps inner, dropping secret findings IsPlaceholder
// classifies as placeholder text. audit may be nil; when non-nil, every
// suppressed finding is also forwarded to audit with SuppressedBy set to
// "placeholder" (tagged, not silently dropped) instead of vanishing into
// only the aggregate stderr count — this is the --show-suppressed
// mechanism (issue #290). audit is typically the raw output sink so a
// suppressed finding still appears in --format json/table/sarif for
// auditing, without re-entering dedup/counting/--fail-on (audit.Emit is
// called directly, bypassing every sink downstream of this one in the
// normal chain).
func NewPlaceholderFilter(inner Sink, audit Sink) Sink {
	return &placeholderSink{inner: inner, audit: audit}
}

func (p *placeholderSink) Emit(f Finding) {
	if f.Result.ExtraData["finding_class"] != "pii" && IsPlaceholder(f.Result.Raw) {
		p.mu.Lock()
		p.suppCount++
		p.mu.Unlock()
		if p.audit != nil {
			f.SuppressedBy = "placeholder"
			p.audit.Emit(f)
		}
		return
	}
	p.inner.Emit(f)
}

func (p *placeholderSink) Close() error { return p.inner.Close() }

// SuppressedCount returns how many findings the placeholder filter
// muted across the scan. Mirrors allowlistSink.SuppressedCount so the
// CLI can surface a "filtered N placeholder(s)" line on stderr the
// same way it does for the allowlist.
func (p *placeholderSink) SuppressedCount() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.suppCount
}

// PlaceholderSuppressedCounter is the public accessor — callers hold a
// Sink and want the count without knowing the concrete type. Returns
// -1 when sink is not a placeholderSink so future wrapping layers can
// distinguish "no placeholder filter installed" from "zero hits".
func PlaceholderSuppressedCounter(s Sink) int64 {
	if p, ok := s.(*placeholderSink); ok {
		return p.SuppressedCount()
	}
	return -1
}

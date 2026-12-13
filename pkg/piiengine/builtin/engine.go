package builtin

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/plenoai/pleno-dlp/pkg/piiengine"
)

const (
	windowSize  = 64 << 10
	contextSize = 4 << 10
)

type scanClass uint8

const (
	scanOrdinary scanClass = iota
	scanContext
	scanNumber
	scanName
	scanUnicode
)

var scanByByte = func() [256]scanClass {
	var classes [256]scanClass
	for char := '0'; char <= '9'; char++ {
		classes[char] = scanNumber
	}
	for char := 'A'; char <= 'Z'; char++ {
		classes[char] = scanName
	}
	for _, char := range " :=" {
		classes[char] = scanContext
	}
	for _, char := range "+(" {
		classes[char] = scanNumber
	}
	for char := utf8.RuneSelf; char < len(classes); char++ {
		classes[char] = scanUnicode
	}
	return classes
}()

type Engine struct{}

func New() *Engine { return &Engine{} }

func (engine *Engine) Analyze(ctx context.Context, text, _ string) ([]piiengine.Finding, error) {
	return engine.AnalyzeReader(ctx, strings.NewReader(text), int64(len(text)))
}

func (engine *Engine) AnalyzeReader(ctx context.Context, reader io.ReaderAt, length int64) ([]piiengine.Finding, error) {
	return engine.analyzeReader(ctx, reader, length, false)
}

func (engine *Engine) analyzeReader(ctx context.Context, reader io.ReaderAt, length int64, redact bool) ([]piiengine.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	size := int(length)
	if size < 0 || int64(size) != length || reader == nil && size != 0 {
		return nil, errors.New("builtin: invalid reader or size")
	}
	buffer := make([]byte, min(size, windowSize+2*contextSize))
	previousStart, previousEnd := 0, 0
	var findings []piiengine.Finding
	for offset, cursor := 0, 0; offset < size; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		start := max(0, offset-contextSize)
		next := offset + min(size-offset, windowSize)
		end := next + min(size-next, contextSize)
		text := buffer[:end-start]
		retained := copy(text, buffer[start-previousStart:previousEnd-previousStart])
		if block := text[retained:]; len(block) != 0 {
			count, err := reader.ReadAt(block, int64(previousEnd))
			if err != nil && !errors.Is(err, io.EOF) {
				return nil, err
			}
			if count != len(block) {
				return nil, io.ErrUnexpectedEOF
			}
		}
		previousStart, previousEnd = start, end
		if offset == 0 && bytes.IndexByte(text[:min(len(text), 512)], 0) >= 0 {
			return nil, ctx.Err()
		}
		var err error
		cursor, findings, err = engine.analyzeWindow(ctx, text, start, cursor-start, next-start, findings, redact)
		if err != nil {
			return nil, err
		}
		cursor += start
		offset = next
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return findings, nil
}

func (engine *Engine) analyzeWindow(ctx context.Context, text []byte, origin, pos, limit int, findings []piiengine.Finding, redact bool) (int, []piiengine.Finding, error) {
	emailStart, emailEnd := nextEmail(text, pos)
	var names nameScanner
	checkAt := pos
	for pos < limit {
		if pos >= checkAt {
			if err := ctx.Err(); err != nil {
				return 0, nil, err
			}
			checkAt = pos + 4096
		}
		if pos == emailStart {
			findings = appendFinding(findings, text, origin, emailStart, emailEnd, "EMAIL_ADDRESS", 0.95)
			pos = emailEnd
			emailStart, emailEnd = nextEmail(text, pos)
			continue
		}
		first := text[pos]
		class := scanByByte[first]
		if class == scanOrdinary {
			pos++
			continue
		}
		char, width := rune(first), 1
		if class == scanUnicode {
			char, width = names.decode(text, pos)
			switch {
			case char == '：' || char == 'は' || char == '〒':
				class = scanContext
			case isNumberStart(char):
				class = scanNumber
			}
		}
		start, end := pos, pos
		var kind string
		score := 0.85
		switch class {
		case scanNumber:
			kind, end, score = numberAt(text, pos, redact)
		case scanContext:
			kind, start, end = contextAt(text, pos, char, width)
			if char == 'は' && end <= start {
				kind, start, end = "PERSON", pos, names.nameAt(text, pos, char)
			}
		case scanName, scanUnicode:
			kind, end = "PERSON", names.nameAt(text, pos, char)
			if redact && end > pos && redactionFieldRoleAt(text, pos, end) {
				end = pos
			}
		}
		if redact && end <= start && (class == scanContext || char == '＝' || char == 'が' || char == '　') {
			kind = "PERSON"
			start, end = redactionNameAt(text, pos, char, width)
		}
		if end <= start {
			pos += width
			continue
		}
		if kind == "ADDRESS" && emailStart < end {
			emailStart, emailEnd = nextEmail(text, end)
		}
		for emailStart < end {
			if start < emailStart {
				findings = appendFinding(findings, text, origin, start, emailStart, kind, score)
			}
			findings = appendFinding(findings, text, origin, emailStart, emailEnd, "EMAIL_ADDRESS", 0.95)
			start = max(start, emailEnd)
			emailStart, emailEnd = nextEmail(text, emailEnd)
		}
		if start < end {
			findings = appendFinding(findings, text, origin, start, end, kind, score)
		}
		pos = max(start, end)
	}
	return pos, findings, nil
}

func nextEmail(text []byte, from int) (int, int) {
	for search := from; search < len(text); {
		offset := bytes.IndexByte(text[search:], '@')
		if offset < 0 {
			break
		}
		at := search + offset
		start, end := emailAt(text, at)
		if start >= from && end > start {
			return start, end
		}
		search = at + 1
	}
	return len(text), len(text)
}

func appendFinding(findings []piiengine.Finding, text []byte, origin, start, end int, kind string, score float64) []piiengine.Finding {
	return append(findings, piiengine.Finding{
		EntityType: kind, Start: origin + start, End: origin + end, Text: string(text[start:end]), Score: score,
	})
}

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
	contextSize = 1024
)

type Engine struct{}

func New() *Engine { return &Engine{} }

func (engine *Engine) Analyze(ctx context.Context, text, _ string) ([]piiengine.Finding, error) {
	return engine.AnalyzeReader(ctx, strings.NewReader(text), int64(len(text)))
}

func (engine *Engine) AnalyzeReader(ctx context.Context, reader io.ReaderAt, length int64) ([]piiengine.Finding, error) {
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
	for offset := 0; offset < size; {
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
		matches, err := engine.analyzeWindow(ctx, text)
		if err != nil {
			return nil, err
		}
		for _, match := range matches {
			match.Start += start
			match.End += start
			if match.Start >= offset && match.Start < next {
				findings = append(findings, match)
			}
		}
		offset = next
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return findings, nil
}

func (engine *Engine) analyzeWindow(ctx context.Context, text []byte) ([]piiengine.Finding, error) {
	var findings []piiengine.Finding
	checkAt := 0
	for pos := 0; pos < len(text); {
		if pos >= checkAt {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			checkAt = pos + 4096
		}
		char, width := rune(text[pos]), 1
		if char >= utf8.RuneSelf {
			char, width = utf8.DecodeRune(text[pos:])
		}
		start, end := pos, pos
		var kind string
		var score float64
		switch {
		case char == '@':
			start, end = emailAt(text, pos)
			kind, score = "EMAIL_ADDRESS", 0.95
		case isNumberStart(char):
			kind, end, score = numberAt(text, pos)
		case char == ':' || char == '：' || char == '=' || char == 'は' || char == '〒' || char == ' ':
			kind, start, end = contextAt(text, pos, char, width)
			score = 0.85
		}
		if end <= start {
			pos += width
			continue
		}
		findings = append(findings, piiengine.Finding{
			EntityType: kind, Start: start, End: end, Text: string(text[start:end]), Score: score,
		})
		pos = end
	}
	return findings, nil
}

package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/plenoai/pleno-dlp/pkg/piiengine/sequence"
)

const (
	maxFileBytes = 256 << 20
	maxExamples  = 250000
)

func delimiter(decoder *json.Decoder, want json.Delim) bool {
	token, err := decoder.Token()
	return err == nil && token == want
}

func object(decoder *json.Decoder, fields []string, read func(string) bool) bool {
	if !delimiter(decoder, '{') {
		return false
	}
	seen := 0
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		slot := slices.Index(fields, name)
		if err != nil || !ok || slot < 0 || seen&(1<<slot) != 0 || !read(name) {
			return false
		}
		seen |= 1 << slot
	}
	return seen == (1<<len(fields))-1 && delimiter(decoder, '}')
}

func readSpan(decoder *json.Decoder, span *sequence.Span) bool {
	return object(decoder, []string{"label", "start", "end"}, func(name string) bool {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		if name == "label" {
			label, ok := token.(string)
			span.Label = label
			return ok
		}
		number, ok := token.(json.Number)
		if !ok {
			return false
		}
		value, err := number.Int64()
		if err != nil || value < 0 || value > sequence.MaxRunes {
			return false
		}
		if name == "start" {
			span.Start = int(value)
		} else {
			span.End = int(value)
		}
		return true
	})
}

func readExample(decoder *json.Decoder, example *sequence.Example) bool {
	return object(decoder, []string{"text", "entities"}, func(name string) bool {
		if name == "text" {
			token, err := decoder.Token()
			text, ok := token.(string)
			example.Text = text
			return err == nil && ok && !strings.ContainsRune(text, utf8.RuneError)
		}
		if !delimiter(decoder, '[') {
			return false
		}
		for decoder.More() {
			var span sequence.Span
			if len(example.Entities) >= sequence.MaxRunes || !readSpan(decoder, &span) {
				return false
			}
			example.Entities = append(example.Entities, span)
		}
		return delimiter(decoder, ']')
	})
}

func readCorpus(reader io.Reader) ([]sequence.Example, error) {
	limited := &io.LimitedReader{R: reader, N: maxFileBytes + 1}
	decoder := json.NewDecoder(limited)
	decoder.UseNumber()
	if !delimiter(decoder, '[') {
		return nil, errors.New("expected an array")
	}
	var examples []sequence.Example
	runes, spans := 0, 0
	for decoder.More() {
		var example sequence.Example
		if !readExample(decoder, &example) {
			return nil, fmt.Errorf("record %d: invalid JSON schema or encoding", len(examples)+1)
		}
		slices.SortFunc(example.Entities, func(first, second sequence.Span) int {
			return cmp.Compare(first.Start, second.Start)
		})
		if err := example.Validate(); err != nil {
			return nil, fmt.Errorf("record %d: %w", len(examples)+1, err)
		}
		runes += utf8.RuneCountInString(example.Text)
		spans += len(example.Entities)
		if len(examples) >= maxExamples || runes > sequence.MaxCorpusRunes {
			return nil, errors.New("corpus size limit exceeded")
		}
		examples = append(examples, example)
	}
	if !delimiter(decoder, ']') {
		return nil, errors.New("incomplete JSON array")
	}
	if _, err := decoder.Token(); err != io.EOF || limited.N == 0 {
		return nil, errors.New("trailing data or file size limit exceeded")
	}
	if spans == 0 {
		return nil, errors.New("corpus has no annotated spans")
	}
	return examples, nil
}

func loadCorpus(path string) ([]sequence.Example, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("failed to open corpus")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxFileBytes {
		return nil, errors.New("invalid corpus file or file size limit exceeded")
	}
	return readCorpus(file)
}

type record struct {
	Text     string          `json:"text"`
	Entities []sequence.Span `json:"entities"`
}

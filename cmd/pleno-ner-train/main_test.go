package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/plenoai/pleno-dlp/pkg/piiengine/sequence"
)

func TestReadCorpus(t *testing.T) {
	input := `[{"text":"🧪X日","entities":[{"label":"ADDRESS","start":2,"end":3},{"end":2,"start":1,"label":"PERSON"}]},{"entities":[],"text":"Z"}]`
	examples, err := readCorpus(strings.NewReader(input))
	if err != nil || len(examples) != 2 {
		t.Fatalf("expected two records, got %d: %v", len(examples), err)
	}
	want := []sequence.Span{{Label: "PERSON", Start: 1, End: 2}, {Label: "ADDRESS", Start: 2, End: 3}}
	if !slices.Equal(examples[0].Entities, want) || len(examples[1].Entities) != 0 {
		t.Fatal("spans not ordered by code point")
	}
}

func TestRejectInvalidCorpusWithoutEcho(t *testing.T) {
	const valid = `[{"text":"🧪X","entities":[{"label":"PERSON","start":0,"end":2}]}]`
	for index, input := range []string{
		`[]`, `null`, `[{"text":"X","entities":[]}]`, valid + ` {}`, valid[:len(valid)-1],
		strings.Replace(valid, `"text"`, `"Text"`, 1),
		strings.Replace(valid, `"text"`, `"text":"X","text"`, 1),
		strings.Replace(valid, `"text"`, `"secret":"X","text"`, 1),
		strings.Replace(valid, `"entities"`, `"entities":null,"entities"`, 1),
		strings.Replace(valid, `"start":0,`, ``, 1),
		strings.Replace(valid, `"start":0`, `"start":0,"start":1`, 1),
		strings.Replace(valid, `"start":0`, `"start":null`, 1),
		strings.Replace(valid, `"start":0`, `"start":-1`, 1),
		strings.Replace(valid, `"start":0`, `"start":0.5`, 1),
		strings.Replace(valid, `"end":2`, `"end":0`, 1),
		strings.Replace(valid, `"end":2`, `"end":3`, 1),
		strings.Replace(valid, `"end":2`, `"end":99999999999999999999`, 1),
		strings.Replace(valid, `"end":2`, `"end":2},{"label":"ADDRESS","start":1,"end":2`, 1),
		strings.Replace(valid, `PERSON`, `private-value`, 1),
		strings.Replace(valid, `🧪`, "\xff", 1),
		strings.Replace(valid, `🧪`, `\ud800`, 1),
		strings.Replace(valid, `🧪`, strings.Repeat("X", sequence.MaxRunes), 1),
	} {
		_, err := readCorpus(strings.NewReader(input))
		if err == nil || strings.Contains(err.Error(), "private-value") || strings.Contains(err.Error(), "🧪") {
			t.Fatalf("case %d: accepted invalid input or echoed a field", index)
		}
	}
}

func TestStrictCounts(t *testing.T) {
	person := sequence.Span{Label: "PERSON", Start: 0, End: 2}
	address := sequence.Span{Label: "ADDRESS", Start: 0, End: 2}
	partial := sequence.Span{Label: "PERSON", Start: 0, End: 1}
	dev := []sequence.Example{
		{Text: "ab", Entities: []sequence.Span{person}},
		{Text: "cd", Entities: []sequence.Span{person}},
		{Text: "ef", Entities: []sequence.Span{address}},
		{Text: "gh"},
	}
	predictions := map[string][]sequence.Span{"ab": {person, person}, "cd": {partial}, "ef": {person}, "gh": {address}}
	result, err := evaluate(1, dev, func(text string) ([]sequence.Span, error) {
		return predictions[text], nil
	})
	if err != nil || result.Overall != (metrics{TP: 1, FP: 4, FN: 2, Precision: 0.2, Recall: 1.0 / 3, F1: 0.25}) {
		t.Fatalf("wrong micro score: %+v, %v", result.Overall, err)
	}
	counts := result.ByLabel
	want := metrics{TP: 1, FP: 3, FN: 1, Precision: 0.25, Recall: 0.5, F1: 1.0 / 3}
	if *counts["PERSON"] != want || *counts["ADDRESS"] != (metrics{FP: 1, FN: 1}) {
		t.Fatalf("wrong strict score: %+v, %+v", counts["PERSON"], counts["ADDRESS"])
	}
}

func TestCLIRejectsBadArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"-secret-flag"}, {"-epochs", "secret-flag"}, {"-train", "secret-flag", "-dev", "missing", "-out", "missing"}} {
		var output bytes.Buffer
		err := run(args, &output)
		if err == nil || strings.Contains(err.Error(), "secret-flag") || output.Len() != 0 {
			t.Fatal("invalid arguments accepted or echoed")
		}
	}
}

func TestPublishNoOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "placeholder")
	if err := publish(path, []byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := publish(path, []byte{2}); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected existing file error: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(data, []byte{1}) {
		t.Fatal("published file was replaced")
	}
}

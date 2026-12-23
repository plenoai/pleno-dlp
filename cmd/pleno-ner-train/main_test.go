package main

import (
	"bytes"
	"errors"
	"io"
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

// pool has one PERSON, one ADDRESS and one negative family per index and language.
func pool(count int) string {
	var records []string
	for index := range count {
		tag := string(rune('a'+index/26)) + string(rune('a'+index%26))
		records = append(records,
			`{"text":"Name `+tag+` Bob Ray here","entities":[{"label":"PERSON","start":8,"end":15}]}`,
			`{"text":"Lives `+tag+` at 12 Main St","entities":[{"label":"ADDRESS","start":12,"end":22}]}`,
			`{"text":"The `+tag+` report is ready","entities":[]}`,
			`{"text":"氏名 `+tag+` 山田太郎 様","entities":[{"label":"PERSON","start":6,"end":10}]}`,
			`{"text":"住所 `+tag+` 東京都港区 です","entities":[{"label":"ADDRESS","start":6,"end":11}]}`,
			`{"text":"本日は `+tag+` 晴れです","entities":[]}`)
	}
	return "[" + strings.Join(records, ",") + "]"
}

func TestSplitAuditTrain(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	if err := os.WriteFile(path("pool"), []byte(pool(60)), 0o600); err != nil {
		t.Fatal(err)
	}
	limits := []string{"-min-negatives", "6", "-min-contexts", "1"}
	files := []string{"-train", path("train"), "-dev", path("dev"), "-test", path("test")}
	var split bytes.Buffer
	if err := run(slices.Concat([]string{"-split", path("pool")}, files, []string{"-min-negatives", "7"}), &split); !errors.Is(err, errAudit) {
		t.Fatalf("expected an audit failure: %v", err)
	}
	if _, err := os.Lstat(path("train")); !errors.Is(err, os.ErrNotExist) || !strings.Contains(split.String(), "dev en has 6 independent negatives, minimum 7") {
		t.Fatalf("failed audit wrote a split or hid the violation: %s", split.String())
	}
	split.Reset()
	if err := run(slices.Concat([]string{"-split", path("pool")}, files, limits), &split); err != nil {
		t.Fatal(err)
	}
	if err := run(slices.Concat([]string{"-split", path("pool")}, files, limits), io.Discard); err == nil {
		t.Fatal("split replaced existing files")
	}
	var audit bytes.Buffer
	if err := run(slices.Concat([]string{"-audit"}, files, limits), &audit); err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(split.String(), `,"duplicate_texts_dropped":0`, "", 1); audit.String() != want || strings.Contains(want, "Bob") ||
		!strings.Contains(want, `"violations":[]`) || !strings.Contains(want, `"first":"train","second":"dev","texts":{"shared":0,"ratio":0}`) {
		t.Fatalf("audit report differs from the split report:\n%s\n%s", audit.String(), split.String())
	}
	var output bytes.Buffer
	if err := run(slices.Concat(files, limits, []string{"-epochs", "1", "-out", path("model")}), &output); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 3 || lines[0]+"\n" != audit.String() || !strings.Contains(lines[2], `"train_examples":288`) {
		t.Fatalf("unexpected training output: %s", output.String())
	}
	leak := []string{"-train", path("train"), "-dev", path("train"), "-test", path("test"), "-out", path("leak")}
	output.Reset()
	if err := run(slices.Concat(leak, limits), &output); !errors.Is(err, errAudit) || !strings.Contains(output.String(), "train and dev share 288 texts") {
		t.Fatalf("trained on overlapping splits: %v", err)
	}
	if _, err := os.Lstat(path("leak")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed audit wrote a model")
	}
	for _, args := range [][]string{
		slices.Concat([]string{"-audit", "-out", path("other")}, files),
		slices.Concat([]string{"-audit", "-split", path("pool")}, files),
		{"-split", path("pool"), "-train", path("a"), "-dev", path("b")},
		slices.Concat([]string{"-audit", "-min-negatives", "0"}, files),
		slices.Concat([]string{"-audit", "-min-contexts", "0"}, files),
		files,
	} {
		if err := run(args, io.Discard); err == nil || err.Error() != usage {
			t.Fatalf("accepted %d arguments: %v", len(args), err)
		}
	}
}

package sequence

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// fill builds an example from a template whose {LABEL} slots take the values in order.
func fill(template string, values ...string) Example {
	var example Example
	for _, value := range values {
		open, end := strings.Index(template, "{"), strings.Index(template, "}")
		start := utf8.RuneCountInString(example.Text + template[:open])
		example.Text += template[:open] + value
		example.Entities = append(example.Entities, Span{template[open+1 : end], start, start + utf8.RuneCountInString(value)})
		template = template[end+1:]
	}
	example.Text += template
	return example
}

func TestDescribeKeys(t *testing.T) {
	base := describe(fill("Name: {PERSON}, 12 Main St", "Bob"))
	value := describe(fill("Name: {PERSON}, 12 Main St", "Alice Smith"))
	surface := describe(fill("NAME - {PERSON}  345 main st.", "Bob"))
	other := describe(fill("Name: {PERSON}, 12 Main Rd", "Bob"))
	label := describe(fill("Name: {ADDRESS}, 12 Main St", "Bob"))
	if base.text == value.text || base.template != value.template || base.family != value.family {
		t.Fatal("entity values must change the text only")
	}
	if base.template == surface.template || base.family != surface.family {
		t.Fatal("case, digits, punctuation and spacing must change the template only")
	}
	if base.family == other.family || base.family == label.family || base.negative || !describe(Example{Text: "Bob"}).negative {
		t.Fatal("words and labels must separate families")
	}
	if describe(Example{Text: "a\nb"}).family == describe(Example{Text: "a b"}).family {
		t.Fatal("line breaks must separate families")
	}
	for text, want := range map[string]string{"Name: Bob": "en", "Name: 山田": "ja", "なまえ Bob": "ja", "カタカナ": "ja", "Zoë 12": "en"} {
		if got := describe(Example{Text: text}).language; got != want {
			t.Fatalf("language of %q = %s, want %s", text, got, want)
		}
	}
	context := func(template string) digest {
		return describe(fill(template, "Bob", "Tokyo")).contexts[0]
	}
	want := context("a b c {PERSON} d e f {ADDRESS}")
	if want != context("z B, c: {PERSON} D e q {ADDRESS}") || want == context("a x c {PERSON} d e f {ADDRESS}") ||
		want == context("a b c {PERSON} d x f {ADDRESS}") || want == context("a b\nc {PERSON} d e f {ADDRESS}") ||
		context("a {PERSON} {ADDRESS}") == context("a {PERSON} b {ADDRESS}") ||
		want == describe(fill("a b c {ADDRESS} d e f {ADDRESS}", "Bob", "Tokyo")).contexts[0] {
		t.Fatal("a context is the label and two tokens per side within the line")
	}
}

// corpus fills count distinct template families per kind for one split and language.
func corpus(split, language string, count int) []Example {
	word := func(index int) string {
		return string(rune('a'+index/26)) + string(rune('a'+index%26))
	}
	var examples []Example
	for index := range count {
		tag := split + word(index)
		if language == "ja" {
			examples = append(examples,
				fill("氏名 "+tag+" {PERSON} 様", "山田太郎"), fill("住所 "+tag+" {ADDRESS} です", "東京都港区1-2-3"),
				Example{Text: "本日は " + tag + " 晴れです"})
		} else {
			examples = append(examples,
				fill("Name "+tag+" {PERSON} here", "Bob Ray"), fill("Lives "+tag+" at {ADDRESS} now", "12 Main St"),
				Example{Text: "The " + tag + " report is ready"})
		}
	}
	return examples
}

func TestAuditAcceptsDisjointSplits(t *testing.T) {
	var splits []Split
	for _, name := range []string{"train", "dev", "test"} {
		splits = append(splits, Split{name, append(corpus(name, "en", 3), corpus(name, "ja", 3)...)})
	}
	splits[0].Examples = append(splits[0].Examples, splits[0].Examples[0], fill("Name trainaa {PERSON} here", "Al"))
	report, err := Audit(splits, AuditLimits{Negatives: 3, Contexts: 3})
	if err != nil || len(report.Violations) != 0 || len(report.Overlaps) != 3 {
		t.Fatalf("unexpected result: %v, %v", report.Violations, err)
	}
	train := report.Splits[0]
	if train.Records != 20 || train.Texts != 19 || train.Templates != 18 || train.Families != 18 {
		t.Fatalf("wrong split counts: %+v", train)
	}
	english := train.Languages["en"]
	if english.Records != 11 || english.Negatives != 3 || english.IndependentNegatives != 3 ||
		english.Entities["PERSON"] != 5 || english.Contexts["PERSON"] != 3 || english.Contexts["ADDRESS"] != 3 || english.Contexts["ORGANIZATION"] != 0 {
		t.Fatalf("wrong language counts: %+v", english)
	}
	for _, pair := range report.Overlaps {
		if pair.Texts != (Overlap{}) || pair.Families != (Overlap{}) || len(pair.Contexts) != 4 || pair.Contexts["ja/ADDRESS"] != (Overlap{}) {
			t.Fatalf("unexpected overlap: %+v", pair)
		}
	}
	first, _ := json.Marshal(report)
	for index := range splits {
		slices.Reverse(splits[index].Examples)
	}
	again, _ := Audit(splits, AuditLimits{Negatives: 3, Contexts: 3})
	second, _ := json.Marshal(again)
	if string(first) != string(second) || strings.Contains(string(first), "Bob") || strings.Contains(string(first), "trainaa") {
		t.Fatal("report depends on record order or contains corpus text")
	}
}

func TestAuditViolations(t *testing.T) {
	train := append(corpus("train", "en", 4), corpus("train", "ja", 2)...)
	dev := corpus("dev", "en", 2)
	dev = append(dev,
		train[0],                                // same text
		fill("Name trainab {PERSON} here", "X"), // same masked template, new text
		Example{Text: "THE trainac report, is ready!"}, // same family, new template
		Example{Text: "The trainad report is ready"},   // shared negative
	)
	report, err := Audit([]Split{{"train", train}, {"dev", dev}}, AuditLimits{Negatives: 3, Contexts: 3})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"train and dev share 2 texts",
		"train and dev share 3 masked templates",
		"train and dev share 4 template families",
		"train en has 2 independent negatives, minimum 3",
		"train ja has 2 independent negatives, minimum 3",
		"train ja has 2 PERSON contexts, minimum 3",
		"train ja has 2 ADDRESS contexts, minimum 3",
		"dev en has 2 independent negatives, minimum 3",
		"dev en has 2 ADDRESS contexts, minimum 3",
		"dev ja has 0 independent negatives, minimum 3",
		"dev ja has 0 PERSON contexts, minimum 3",
		"dev ja has 0 ADDRESS contexts, minimum 3",
	}
	if !slices.Equal(report.Violations, want) {
		t.Fatalf("violations:\n%s", strings.Join(report.Violations, "\n"))
	}
	pair := report.Overlaps[0]
	if pair.Texts != (Overlap{2, 0.2}) || pair.Families != (Overlap{4, 0.4}) || pair.Contexts["en/PERSON"] != (Overlap{2, 0.5}) ||
		report.Splits[1].Languages["en"].Negatives != 4 || report.Splits[1].Languages["ja"].Records != 0 {
		t.Fatalf("wrong overlaps: %+v", pair)
	}
	for _, invalid := range [][]Split{nil, {{"train", []Example{{Text: "a", Entities: []Span{{"PERSON", 0, 2}}}}}}} {
		if _, err := Audit(invalid, AuditLimits{}); err == nil {
			t.Fatal("accepted invalid input")
		}
	}
	if _, err := Audit([]Split{{"train", train}}, AuditLimits{Negatives: -1}); err == nil {
		t.Fatal("accepted a negative limit")
	}
}

func TestPartitionSeparatesFamilies(t *testing.T) {
	var pool []Example
	for _, language := range []string{"en", "ja"} {
		for _, example := range corpus("pool", language, 40) {
			pool = append(pool, example)
			if len(example.Entities) == 1 {
				variant := example
				variant.Text += "!"
				pool = append(pool, variant)
			}
		}
	}
	pool = append(pool, pool[0], pool[5])
	splits, duplicates, err := Partition(pool)
	if err != nil || duplicates != 2 || len(splits) != 3 {
		t.Fatalf("Partition: %d duplicates, %v", duplicates, err)
	}
	report, err := Audit(splits, AuditLimits{Negatives: 4, Contexts: 2})
	if err != nil || len(report.Violations) != 0 {
		t.Fatalf("partition failed its audit: %v, %v", report.Violations, err)
	}
	for index, want := range map[int][2]int{0: {160, 32}, 1: {20, 4}, 2: {20, 4}} {
		for _, language := range []string{"en", "ja"} {
			counts := report.Splits[index].Languages[language]
			if counts.Records != want[0] || counts.IndependentNegatives != want[1] {
				t.Fatalf("%s %s: %+v", report.Splits[index].Name, language, counts)
			}
		}
	}
	assigned := map[string]string{}
	for _, split := range splits {
		for _, example := range split.Examples {
			assigned[example.Text] = split.Name
		}
	}
	slices.Reverse(pool)
	reversed, _, _ := Partition(pool)
	for _, split := range reversed {
		for _, example := range split.Examples {
			if assigned[example.Text] != split.Name {
				t.Fatal("assignment depends on record order")
			}
		}
	}
	if _, _, err := Partition([]Example{{}}); err == nil {
		t.Fatal("accepted an invalid example")
	}
}

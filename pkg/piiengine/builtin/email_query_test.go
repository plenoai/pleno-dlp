package builtin

import (
	"reflect"
	"strings"
	"testing"
)

func TestEmailQueryContext(test *testing.T) {
	const source = "dispatch@origin.invalid"
	const target = "desk+red=blue?mode=day@relay.invalid"
	const quoted = `"worker@inner.invalid \"live\""@outer.invalid`
	const plain = "ledger?zone=west&flag=on@notes.invalid"
	const next = "archive@store.invalid"
	path := "経路：https://node.invalid/" + strings.Repeat("part/", contextSize/5+1)
	message := "宛先：mailto:" + source + "?topic=" + strings.Repeat("note", contextSize/4+1)
	for _, example := range []struct {
		name   string
		prefix string
		value  string
		suffix string
		want   []string
	}{
		{"query after clipped path", path + "?route.code=", target, "。", []string{target}},
		{"bracketed key", path + "?group[]=", next, "。", []string{next}},
		{"no question mark in view", message + "&transport=", next, "。", []string{source, next}},
		{"assignments after clipped subject", message + "&desk-list=", target, "&channel=" + next, []string{source, target, next}},
		{"quoted assignment", message + "&shift=", quoted, "。", []string{source, quoted}},
		{"ordinary local punctuation", "本文：", plain, "。", []string{plain}},
		{"ordinary local after a long list item", strings.Repeat("v", contextSize) + ",", plain, "", []string{plain}},
		{"angle mailbox", "<", plain, ">", []string{plain}},
		{"no assignment separator", path + "field=", next, "", nil},
		{"empty parameter name", message + "&=", next, "", []string{source}},
		{"fragment", path + "#section?slot=", next, "", nil},
		{"broken local", message + "&zone=", "bad..atom@relay.invalid", " " + next, []string{source, next}},
		{"overlong local", path + "?mode=", strings.Repeat("p", emailLocalLimit+1) + "@relay.invalid", "", nil},
		{"broken domain", path + "?unit=", "desk@relay..invalid", "", nil},
	} {
		test.Run(example.name, func(caseTest *testing.T) {
			body := example.prefix + example.value + example.suffix
			anchor := len(example.prefix)
			at := anchor + strings.LastIndexByte(example.value, '@')
			for _, split := range []int{0, anchor - 1, anchor, at, at + 1} {
				padding := ""
				if split > 0 {
					padding = strings.Repeat("x", windowSize-split-1) + "\n"
				}
				input := padding + body
				direct, err := New().Analyze(caseTest.Context(), input, "")
				if err != nil {
					caseTest.Fatal(err)
				}
				reader := &boundedReader{reader: strings.NewReader(input)}
				findings, err := New().AnalyzeReader(caseTest.Context(), reader, int64(len(input)))
				if err != nil || reader.next != int64(len(input)) || !reflect.DeepEqual(findings, direct) {
					caseTest.Fatalf("split %d: reader %v, %v after %d bytes, direct %v", split, findings, err, reader.next, direct)
				}
				if len(findings) != len(example.want) {
					caseTest.Errorf("split %d: got %v, want %v", split, findings, example.want)
					continue
				}
				for index, raw := range example.want {
					start := len(padding) + strings.Index(body, raw)
					finding := findings[index]
					if finding.EntityType != "EMAIL_ADDRESS" || finding.Text != raw || finding.Start != start || finding.End != start+len(raw) {
						caseTest.Errorf("split %d: got %+v, want %q at byte %d", split, finding, raw, start)
					}
				}
			}
		})
	}
}

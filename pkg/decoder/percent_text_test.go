package decoder

import (
	"context"
	"io"
	"strings"
	"testing"
)

func TestPercentTextVariants(test *testing.T) {
	for _, sample := range []struct {
		name, encoded, want string
	}{
		{"adjacent", "%E6%97%A5%E6%9C%AC", "日本"},
		{"mixed", "%E6%97\xa5+é%2B%25%Z%", "日 é+%%Z%"},
		{"spaces", "%C3%A9%09\r\n\u3000\u00a0", "é\t\r\n\u3000\u00a0"},
		{"combining", "%65%CC%81", "e\u0301"},
		{"replacement", "%EF%BF%BD", "\ufffd"},
		{"no pair", "%41界%42", ""},
		{"legacy rounded budget", "%41%42cd\xff\x00", "ABcd\xff\x00"},
		{"legacy truncated", "%41%42cd\xe2", "ABcd\xe2"},
		{"over budget", "%41%42c\xff\x00", ""},
		{"overlong", "%C0%AF", ""},
		{"surrogate", "%ED%A0%80", ""},
		{"out of range", "%F4%90%80%80", ""},
		{"interrupted", "%E6%97+%A5", ""},
		{"binary", "%FF%00界", ""},
		{"nul", "%C3%A9%00", ""},
		{"form feed", "%C3%A9%0C", ""},
		{"delete", "%C3%A9%7F", ""},
		{"next line control", "%C2%85", ""},
		{"format", "%E2%80%8B", ""},
	} {
		test.Run(sample.name, func(test *testing.T) {
			checkPercentText(test, sample.encoded, sample.want)
		})
	}
}

func TestPercentTextFlushBoundary(test *testing.T) {
	for split := 1; split <= 3; split++ {
		prefix := strings.Repeat("é", (32*1024-4)/2) + strings.Repeat("x", 4-split)
		checkPercentText(test, prefix+"%F0%9F%90%88", prefix+"🐈")
		checkPercentText(test, prefix+"%F0%9F%90%00", "")
		checkPercentText(test, "%C3%A9"+prefix[2:]+"%F0%9F%90"[:3*split], "")
	}
}

func checkPercentText(test *testing.T, encoded, want string) {
	test.Helper()
	var buffered, streamed []byte
	for _, variant := range Variants([]byte(encoded)) {
		if variant.Source == "percent" {
			buffered = variant.Data
		}
	}
	err := WalkVariants(context.Background(), strings.NewReader(encoded), int64(len(encoded)), func(source string, reader io.ReaderAt, size int64) error {
		if source != "percent" {
			return nil
		}
		var err error
		streamed, err = io.ReadAll(io.NewSectionReader(reader, 0, size))
		return err
	})
	if err != nil {
		test.Fatal(err)
	}
	if string(buffered) != want || string(streamed) != want {
		test.Fatalf("input length %d: expected %d bytes, got buffer %d, stream %d or mismatched content", len(encoded), len(want), len(buffered), len(streamed))
	}
}

package decoder

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
)

type base64SourceRangeCase struct {
	decoded [2]int64
	source  [2]int64
}

func TestBase64SourceRange(tester *testing.T) {
	for _, test := range []struct {
		name     string
		encoding *base64.Encoding
		tail     string
		last     [2]int64
	}{
		{"standard-two-padding", base64.StdEncoding, "x", [2]int64{32, 36}},
		{"standard-one-padding", base64.StdEncoding, "xy", [2]int64{33, 36}},
		{"standard-raw", base64.RawStdEncoding, "x", [2]int64{32, 34}},
		{"url-padded", base64.URLEncoding, "xy", [2]int64{33, 36}},
		{"url-raw", base64.RawURLEncoding, "x", [2]int64{32, 34}},
		{"url-complete", base64.URLEncoding, "", [2]int64{30, 32}},
	} {
		tester.Run(test.name, func(tester *testing.T) {
			payload := strings.Repeat("ab?", 8) + test.tail
			encoded := test.encoding.EncodeToString([]byte(payload))
			decodedEnd := int64(len(payload))
			checkBase64SourceRanges(tester, "["+encoded+"]", []base64SourceRangeCase{
				{[2]int64{decodedEnd - 1, decodedEnd}, [2]int64{1 + test.last[0], 1 + test.last[1]}},
				{[2]int64{2, 4}, [2]int64{3, 7}},
				{[2]int64{3, 6}, [2]int64{5, 9}},
				{[2]int64{0, 3}, [2]int64{1, 5}},
				{[2]int64{0, decodedEnd}, [2]int64{1, 1 + int64(len(encoded))}},
			})
		})
	}
}

func TestBase64SourceRangeAcrossRuns(tester *testing.T) {
	firstPayload := strings.Repeat("ab?", 17*1024) + "x"
	secondPayload := strings.Repeat("ab?", 8) + "xy"
	first := base64.StdEncoding.EncodeToString([]byte(firstPayload))
	second := base64.URLEncoding.EncodeToString([]byte(secondPayload))
	between := "|" + strings.Repeat("A", 36) + "|"
	firstDecodedEnd := int64(len(firstPayload))
	secondDecodedStart := firstDecodedEnd + 1
	secondDecodedEnd := secondDecodedStart + int64(len(secondPayload))
	firstSourceEnd := 1 + int64(len(first))
	secondSourceStart := firstSourceEnd + int64(len(between))
	secondSourceEnd := secondSourceStart + int64(len(second))
	checkBase64SourceRanges(tester, "["+first+between+second+"]", []base64SourceRangeCase{
		{[2]int64{49149, 49153}, [2]int64{65533, 65539}},
		{[2]int64{firstDecodedEnd - 1, secondDecodedStart + 2}, [2]int64{firstSourceEnd - 4, secondSourceStart + 3}},
		{[2]int64{firstDecodedEnd, secondDecodedStart + 2}, [2]int64{secondSourceStart, secondSourceStart + 3}},
		{[2]int64{firstDecodedEnd - 1, secondDecodedStart}, [2]int64{firstSourceEnd - 4, firstSourceEnd}},
		{[2]int64{firstDecodedEnd, secondDecodedStart}, [2]int64{}},
		{[2]int64{0, secondDecodedStart}, [2]int64{1, firstSourceEnd}},
		{[2]int64{firstDecodedEnd - 1, secondDecodedEnd}, [2]int64{firstSourceEnd - 4, secondSourceEnd}},
	})
}

func checkBase64SourceRanges(tester *testing.T, input string, cases []base64SourceRangeCase) {
	tester.Helper()
	spans := make([][2]int64, len(cases))
	for index, test := range cases {
		spans[index] = test.decoded
	}
	streamRanges, streamOK, err := StreamSourceSpans(context.Background(), strings.NewReader(input), int64(len(input)), "base64", spans)
	if err != nil {
		tester.Fatal(err)
	}
	data := []byte(input)
	for index, test := range cases {
		wantOK := test.source[1] > test.source[0]
		start, end, ok := SourceSpan("base64", data, int(test.decoded[0]), int(test.decoded[1]))
		if got := [2]int64{int64(start), int64(end)}; got != test.source || ok != wantOK {
			tester.Errorf("SourceSpan(%v) = (%v, %t), want (%v, %t)", test.decoded, got, ok, test.source, wantOK)
		}
		if streamRanges[index] != test.source || streamOK[index] != wantOK {
			tester.Errorf("StreamSourceSpans(%v) = (%v, %t), want (%v, %t)", test.decoded, streamRanges[index], streamOK[index], test.source, wantOK)
		}
	}
}

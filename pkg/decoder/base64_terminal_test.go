package decoder

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestBase64TerminalRanges(tester *testing.T) {
	const prefix = "!!["
	for _, format := range []struct {
		name     string
		encoding *base64.Encoding
	}{
		{"standard", base64.StdEncoding},
		{"url", base64.URLEncoding},
		{"raw-standard", base64.RawStdEncoding},
		{"raw-url", base64.RawURLEncoding},
	} {
		for _, tail := range []string{"a", "ab", "abc"} {
			tester.Run(format.name+"/"+tail, func(tester *testing.T) {
				payload := strings.Repeat("xy>xy?", 5) + tail
				encoded := format.encoding.EncodeToString([]byte(payload))
				var cases []base64SourceRangeCase
				for end := int64(1); end <= int64(len(payload)); end++ {
					sourceEnd := (end*8 + 5) / 6
					if end == int64(len(payload)) {
						sourceEnd = int64(len(encoded))
					}
					for start := int64(0); start < end; start++ {
						cases = append(cases, base64SourceRangeCase{
							decoded: [2]int64{start, end},
							source:  [2]int64{int64(len(prefix)) + start*8/6, int64(len(prefix)) + sourceEnd},
						})
					}
				}
				checkBase64SourceRanges(tester, prefix+encoded+"]", cases)
			})
		}
	}
}

func TestBase64TerminalRunBoundaries(tester *testing.T) {
	first := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("mn>", 9) + "x"))
	second := base64.URLEncoding.EncodeToString([]byte(strings.Repeat("pq?", 9) + "yz"))
	checkBase64SourceRanges(tester, first+"|"+second, []base64SourceRangeCase{
		{[2]int64{57, 58}, [2]int64{78, 81}},
		{[2]int64{56, 57}, [2]int64{77, 79}},
		{[2]int64{27, 28}, [2]int64{36, 40}},
		{[2]int64{27, 29}, [2]int64{36, 40}},
		{[2]int64{27, 30}, [2]int64{36, 43}},
		{[2]int64{28, 29}, [2]int64{}},
		{[2]int64{28, 28}, [2]int64{}},
		{[2]int64{28, 27}, [2]int64{}},
		{[2]int64{-1, 1}, [2]int64{}},
		{[2]int64{58, 59}, [2]int64{}},
	})
}

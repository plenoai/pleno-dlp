package builtin

import (
	"strings"
	"testing"
)

func TestJapaneseNameSyntacticEvidence(test *testing.T) {
	for _, example := range []struct {
		label string
		input string
		names []string
	}{
		{"single rune", "椿が書類を確認した。𠮷様も出席した。", []string{"𠮷"}},
		{"joined parts", "椿 玲さんへ確認した。", []string{"椿 玲"}},
		{"Latin predicate", "大凪奏が confirmed the record.", []string{"大凪奏"}},
		{"object script", "大凪奏がAを確認した。小凪澪がβ版を承認した。", nil},
		{"object after に", "柳瀬澪に　、　書類の確認を依頼した。", nil},
		{"direct predicate after に", "柳瀬澪に　、　確認を依頼した。", []string{"柳瀬澪"}},
		{"empty predicate", "朝汐凛が、", nil},
		{"read window boundary", strings.Repeat("。", windowSize/len("。")-1) + "北汐雫は　、　書類を確認した。", []string{"北汐雫"}},
	} {
		test.Run(example.label, func(test *testing.T) {
			assertDetectedNames(test, example.input, example.names)
		})
	}
}

package builtin

import (
	"strconv"
	"strings"
	"testing"
)

func BenchmarkAnalyzeProse(benchmark *testing.B) {
	for _, prose := range []struct{ name, text string }{
		{"japanese-sparse", "朝の市場では、色とりどりの野菜が並び、買い物客の声が通りに響いていた。雨上がりの道はまだ少し濡れている。\n"},
		{"japanese-dense", "担当者は瀬川透子です。桐島葉月さんに資料を渡し、北見遥が内容を確認した。氏名：真木 奏\n"},
		{"mixed", "新しいreleaseの手順を確認し、pipelineの結果をチームで共有した。The rollout finished before noon.\n"},
		{"ascii", "The morning market was busy, and the road was still wet after the rain had passed over the town.\n"},
	} {
		for _, size := range []int{64 << 10, 1 << 20} {
			text := strings.Repeat(prose.text, size/len(prose.text)+1)
			benchmark.Run(prose.name+"/"+strconv.Itoa(size>>10)+"KiB", func(benchmark *testing.B) {
				engine := New()
				benchmark.SetBytes(int64(len(text)))
				benchmark.ReportAllocs()
				for benchmark.Loop() {
					if _, err := engine.AnalyzeReader(benchmark.Context(), strings.NewReader(text), int64(len(text))); err != nil {
						benchmark.Fatal(err)
					}
				}
			})
		}
	}
}

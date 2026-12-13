package builtin

import (
	"strings"
	"testing"
)

func TestNameEvidenceInsideSharedContactValues(test *testing.T) {
	for _, example := range []struct {
		input string
		names []string
	}{
		{"Support Contact: Dr. Sela Fern | Reviewer: Linnea Reeve", []string{"Linnea Reeve"}},
		{"Shared Contact: please speak to Elira Heath; Owner: Mavis Flint", []string{"Mavis Flint"}},
		{"Billing Contact = please notify Ivara Alder/Author: Amara Dovell", []string{"Amara Dovell"}},
		{"Help Desk: Prof. Siona Grim; Shared Inbox is where we contact Tavira West. Recipient: Carys Voss", []string{"Carys Voss"}},
		{"Technical Contact: Talin Derrow replied. Dr. Maire Moss signed the record.", []string{"Maire Moss"}},
		{"Shared Contact: Dr. Orna Gannet. Dr. Halie Pike signed the record.", []string{"Halie Pike"}},
		{"Contact Name: Dr. Neris Wold; Recipient: please call Meriel Kestrel", []string{"Neris Wold", "Meriel Kestrel"}},
		{"共通連絡先：紺谷 しの様へ返信します。担当者：露森羽音", []string{"露森羽音"}},
		{"代表窓口：案内は、星梛 澄乃さんへ依頼。宛名：波岬祢々", []string{"波岬祢々"}},
		{"窓口：夕嶺 なぎさ様。霧嶺灯里さんに共有した。", []string{"霧嶺灯里"}},
		{"共同受付：蓮岬 みのりが対応します/氏名：風鳴 小夜", []string{"風鳴 小夜"}},
		{"部署連絡先は灰埼 ほのか様へ確認。個人連絡先は月汐 真弓様", []string{"月汐 真弓"}},
	} {
		test.Run(example.input, func(test *testing.T) {
			assertDetectedNames(test, example.input, example.names)
		})
	}
}

func TestSingleTrailingSlashAfterNameFieldValue(test *testing.T) {
	for _, example := range []struct {
		input string
		names []string
	}{
		{"Name: Celira Venn/", []string{"Celira Venn"}},
		{"Reviewer: Ivara Quill ／ \t\r\n担当者：川汀 澄乃/　\nAuthor: Eleri Flint", []string{"Ivara Quill", "川汀 澄乃", "Eleri Flint"}},
		{"氏名：梅汀月緒／", []string{"梅汀月緒"}},
		{"Contact Name: Dr. Ailsa Wren/", []string{"Ailsa Wren"}},
		{"氏名：春凪ことは／／\nName: Seren Dorne//", nil},
		{"Reviewer: Deryn Frost / archive.txt\n氏名：尾汀あゆ／控え", nil},
		{"Name: Seren Dorne/,archive.txt\n氏名：重凪澪／。控え", nil},
		{"Name: Vessa Brindle /" + strings.Repeat(" ", nameLookAhead) + "archive/report.txt", nil},
		{"Name: Deryn F. /\nReviewer: Erina van／\n氏名：藍 /", nil},
		{"Support Contact: Dr. Mera Heath/\nTessia Heron/\n灰汀里穂／", nil},
	} {
		test.Run(example.input, func(test *testing.T) {
			assertDetectedNames(test, example.input, example.names)
		})
	}
}

func TestJapaneseNameCandidatesInProse(test *testing.T) {
	background := strings.Repeat("夜明けの海辺では、波が岸辺の丸い石を運ぶ。防砂林の小道を抜けると砂浜に出る。", 640)
	input := background +
		"案内図を広げた。秋浜営業部 宇汐いろは様に連絡しました。担当者：𠮷峯 澄葉／\n" +
		background +
		"受付：港北観光事務所様。共同窓口：記録の確認は朝庭 ひよりさんへ依頼する。\n" +
		"山沿いの集落でイリサ・ノルヴァさんに聞いた。そこから夕波朔が出発した。"
	names := []string{"宇汐いろは", "𠮷峯 澄葉", "イリサ・ノルヴァ"}
	assertDetectedNames(test, input, names)
	test.Run("案内所", func(test *testing.T) {
		original := strings.Replace(input, "港北観光事務所様", "港北案内所様", 1)
		assertDetectedNames(test, original, names)
	})
}

func TestJapaneseFacilityRolesWithHonorifics(test *testing.T) {
	for _, example := range []struct {
		input string
		names []string
	}{
		{"西浜救護所様に連絡し、田所様へ確認した。", []string{"田所"}},
		{"夕凪案内係さんからの連絡を、春野朝葉様へ共有した。", []string{"春野朝葉"}},
		{"高岡展示館様／氏名：高岡澪／", []string{"高岡澪"}},
		{"依頼者：古室 莉央さん／担当：朝倉湊氏", []string{"古室 莉央", "朝倉湊"}},
		{"北浜調整室様。安曇新所様が書類を確認した。", []string{"安曇新所"}},
		{"西浦案内担当様、朝倉湊が書類を確認した。", []string{"朝倉湊"}},
	} {
		test.Run(example.input, func(test *testing.T) {
			assertDetectedNames(test, example.input, example.names)
		})
	}
	test.Run("施設と同じ漢字の氏名", func(test *testing.T) {
		input := "南浦資料館様と南浦さんに返信した。"
		findings, err := New().Analyze(test.Context(), input, "")
		if err != nil {
			test.Fatal(err)
		}
		if len(findings) != 1 {
			test.Fatalf("unexpected findings: %+v", findings)
		}
		finding := findings[0]
		if finding.EntityType != "PERSON" || finding.Text != "南浦" || finding.Start != len("南浦資料館様と") ||
			finding.End != len("南浦資料館様と南浦") {
			test.Fatalf("unexpected person finding: %+v", finding)
		}
	})
}

func TestJapaneseNameObjectPredicateRuneLimit(test *testing.T) {
	assertDetectedNames(test, "丹岬奏が"+strings.Repeat("𠮷", 13)+"を確認した。", []string{"丹岬奏"})
	assertDetectedNames(test, "丹岬奏が"+strings.Repeat("𠮷", 14)+"を確認した。", nil)
}

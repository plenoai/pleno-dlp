package builtin

import (
	"slices"
	"strings"
	"testing"
)

func TestNameBeforeAdjacentField(test *testing.T) {
	for _, example := range []struct {
		input string
		names []string
	}{
		{"氏名: 桐島葉月 共有先: 総務部", []string{"桐島葉月"}},
		{"氏名：桐島葉月 共通連絡先：桐島葉月", []string{"桐島葉月"}},
		{"氏名: 桐島葉月共有先: 総務部", []string{"桐島葉月"}},
		{"氏名=桐島 葉月　問い合わせ先＝担当者", []string{"桐島 葉月"}},
		{"担当者: 桐島葉月 責任者: 瀬川透子", []string{"桐島葉月", "瀬川透子"}},
		{"氏名は桐島葉月 携帯電話: 090-1234-0101", []string{"桐島葉月"}},
		{"氏名: 桐島葉月 進捗: 完了", []string{"桐島葉月"}},
		{"Name: Odile Marsh Shared Contact: Odile Marsh", []string{"Odile Marsh"}},
		{"Name: Odile Marsh Shared Contact: Service Desk", []string{"Odile Marsh"}},
		{"name=Odile Marsh support_contact=ops", []string{"Odile Marsh"}},
		{"Name: Odile Marsh office phone: 202-555-0101", []string{"Odile Marsh"}},
		{"Owner: Piet van der Laan team name: core", []string{"Piet van der Laan"}},
		{"氏名: 総務部 瀬川透子", []string{"瀬川透子"}},
		{"担当者: 瀬川透子 総務部", []string{"瀬川透子"}},
		{"担当者: 瀬川 透子 総務部", []string{"瀬川 透子"}},
		{"氏名: 総務部　瀬川 透子", []string{"瀬川 透子"}},
		{"氏名: 総務部 共有先: 受付窓口", nil},
		{"Name: Payment Service Owner: ops", nil},
		{"Name: Release Owner: ops", nil},
		{"Shared Contact: Odile Marsh Team Name: core", nil},
		{"瀬川透子 共有先: 総務部", nil},
		{"Owner: Piet van der shared contact: ops", nil},
	} {
		test.Run(example.input, func(test *testing.T) {
			assertDetectedNames(test, example.input, example.names)
		})
	}
}

func TestNameBeforeAdjacentFieldAcrossWindows(test *testing.T) {
	const clause = "氏名: 桐島葉月 共有先: 総務部 Name: Odile Marsh Shared Contact: Service Desk"
	engine := New()
	for split := 1; split < len(clause); split++ {
		input := strings.Repeat("_", windowSize-split-1) + "\n" + clause
		assertDetectedNames(test, input, []string{"桐島葉月", "Odile Marsh"})
		direct, directErr := engine.Analyze(test.Context(), input, "")
		streamed, streamErr := engine.AnalyzeReader(test.Context(), strings.NewReader(input), int64(len(input)))
		if directErr != nil || streamErr != nil || !slices.Equal(direct, streamed) {
			test.Fatalf("split %d: buffer %v (%v), reader %v (%v)", split, direct, directErr, streamed, streamErr)
		}
	}
}

func TestDepartmentAndDutyLabelsAreNotNames(test *testing.T) {
	for _, value := range []string{
		"財務部", "購買部", "秘書室", "国際課", "経営戦略部", "海外事業課", "代表電話", "夜間当直", "当番", "カスタマーサクセス",
	} {
		assertDetectedNames(test, "氏名: "+value+"\n担当者："+value+"\n", nil)
	}
	for _, name := range []string{"服部", "阿部", "長谷部", "渡部", "物部", "日下部", "安室", "氷室", "小室", "戸部", "広瀬", "海老原", "法月"} {
		assertDetectedNames(test, "氏名: "+name+"\n", []string{name})
	}
}

func TestSubjectsThatAreNotPeopleBeforeEnglishPredicate(test *testing.T) {
	for _, text := range []string{"仕様は approved by all", "製品仕様は reviewed", "模様が reported", "本件が sent to the team", "東京が approved", "会議は scheduled the call"} {
		assertDetectedNames(test, text, nil)
	}
	for _, example := range []struct{ text, name string }{
		{"森様は approved", "森"},
		{"本多様が confirmed", "本多"},
		{"山田一様が confirmed", "山田一"},
		{"氏名: 森はる", "森はる"},
		{"氏名: 井沢かほり", "井沢かほり"},
		{"井沢が confirmed", "井沢"},
	} {
		assertDetectedNames(test, example.text, []string{example.name})
	}
}

func TestAddressFieldsKeepTheCompleteValue(test *testing.T) {
	for _, example := range []struct{ text, want string }{
		{"配達番号: 4821 住所:「大津市北原町　3-14-2」", "大津市北原町　3-14-2"},
		{"送付先: 大津市北原町　３丁目１４番２号", "大津市北原町　３丁目１４番２号"},
		{"Item no. 7731 address: 48 Quarry Lane, Apt 3,\nMilford, CT 06460\nqty 2", "48 Quarry Lane, Apt 3,\nMilford, CT 06460"},
		{"address: 48 Quarry Lane\r\nMilford, CT 06460-1234", "48 Quarry Lane\r\nMilford, CT 06460-1234"},
		{"address: 48 Quarry Lane\nOrder number is 12345", "48 Quarry Lane"},
		{"address: 48 Quarry Lane\nMilford, on 06460", "48 Quarry Lane"},
		{"address: 48 Quarry Lane, Milford, CT 06460", "48 Quarry Lane, Milford, CT 06460"},
		{"Session 204 Milford, CT 06460", ""},
		{"講座番号 12 大津市北原町 520-0033", ""},
		{"住所: 大津市北原町 3回目の講座", ""},
		{"address: SKU 7731", ""},
	} {
		for _, split := range []int{0, 1, 9, 17, 33} {
			prefix := ""
			if split != 0 {
				prefix = strings.Repeat("_", windowSize-split-1) + "\n"
			}
			findings := analyzeContactFixture(test, prefix+example.text, false)
			var got []string
			for _, finding := range findings {
				if finding.EntityType == "ADDRESS" {
					got = append(got, finding.Text)
				}
			}
			if example.want == "" && len(got) != 0 || example.want != "" && !slices.Equal(got, []string{example.want}) {
				test.Errorf("%q at split %d: got %q, want %q", example.text, split, got, example.want)
			}
		}
	}
}

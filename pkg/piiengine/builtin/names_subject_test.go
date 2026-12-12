package builtin

import (
	"strings"
	"testing"
)

func TestJapaneseCaseBeforeEnglishPredicate(test *testing.T) {
	engine := New()
	for _, sample := range []struct {
		text string
		want string
	}{
		{"新棟へ confirmed", ""},
		{"内訳を already reviewed", ""},
		{"会場に\twill reply", ""},
		{"改札で　said", ""},
		{"代表団と\u00a0agreed", ""},
		{"草案の is the owner", ""},
		{"南口から signed", ""},
		{"倉庫より sent the parcel", ""},
		{"終点まで should call", ""},
		{"ロビーへ will report", ""},
		{"青原 真由に replied", ""},
		{"発券機 を verified", ""},
		{"会場には confirmed", ""},
		{"新棟へも、 approved", ""},
		{"内訳を reviewed。井沢が confirmed", "井沢"},
		{"青原 真由 replied", "青原 真由"},
		{"岩科葵が will reply", "岩科葵"},
		{"井沢はreviewed", "井沢"},
		{"三坂も、 agreed", "三坂"},
		{"桐沢みなと signed", "桐沢みなと"},
		{"緑川　かえで reviewed", "緑川　かえで"},
		{"江守こより will review", "江守こより"},
		{"深谷あやのは submitted", "深谷あやの"},
		{"篠森さんへ confirmed", "篠森"},
		{"氏名：青原真由に replied", "青原真由"},
		{"氏名：青原真由　に replied", "青原真由"},
		{"氏名：桐沢みなと", "桐沢みなと"},
		{"岩科葵に連絡しました。", "岩科葵"},
		{"青原真由を紹介します。", "青原真由"},
		{"Lina Vale reviewed", "Lina Vale"},
	} {
		findings, err := engine.Analyze(test.Context(), sample.text, "")
		if err != nil {
			test.Fatal(err)
		}
		if sample.want == "" {
			if len(findings) != 0 {
				test.Errorf("%q: unexpected match %q", sample.text, findings[0].Text)
			}
			continue
		}
		start := strings.Index(sample.text, sample.want)
		if len(findings) != 1 || findings[0].EntityType != "PERSON" || findings[0].Text != sample.want ||
			findings[0].Start != start || findings[0].End != start+len(sample.want) {
			test.Errorf("%q: want only PERSON %q at byte %d", sample.text, sample.want, start)
		}
	}
}

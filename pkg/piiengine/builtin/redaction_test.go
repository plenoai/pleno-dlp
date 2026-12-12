package builtin

import (
	"strings"
	"testing"
)

func TestRedactionSensitiveNumbersUnderIdentifierLabels(test *testing.T) {
	engine := New()
	for _, fixture := range []struct {
		label, value, kind string
	}{
		{"order_id=", "4111111111111111", "CREDIT_CARD"},
		{"商品番号：", "１２３４－５６７８－９０１８", "JP_MY_NUMBER"},
		{"invoice number: ", "219-54-6780", "US_SSN"},
		{"order_id: ", "4111\x001111\x001111\x001111", "CREDIT_CARD"},
		{"order_id=", "4111111111111112", ""},
		{"商品番号：", "１２３４－５６７８－９０１７", ""},
		{"invoice number: ", "666-54-6780", ""},
		{"order_id: ", "219546780", ""},
		{"order_id: ", "123456789018", ""},
		{"order_id: ", "202-555-0146", ""},
	} {
		prefix := strings.Repeat("_", windowSize-len(fixture.label)-5) + "\n" + fixture.label
		text := prefix + fixture.value + ";"
		scanned, err := engine.Analyze(test.Context(), text, "")
		if err != nil || len(scanned) != 0 {
			test.Errorf("scan of %q: %v, %v", fixture.value, scanned, err)
		}
		findings, err := engine.AnalyzeForRedaction(test.Context(), text)
		if err != nil {
			test.Fatal(err)
		}
		if fixture.kind == "" {
			if len(findings) != 0 {
				test.Errorf("mask analysis of %q returned %v", fixture.value, findings)
			}
			continue
		}
		if len(findings) != 1 || findings[0].EntityType != fixture.kind || findings[0].Text != fixture.value ||
			findings[0].Start != len(prefix) || findings[0].End != len(prefix)+len(fixture.value) {
			test.Errorf("mask analysis of %q returned %v, want one %s at byte %d", fixture.value, findings, fixture.kind, len(prefix))
		}
	}
}

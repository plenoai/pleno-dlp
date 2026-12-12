package crash

import (
	"testing"
	"time"
)

func TestCrashSpoolMasksSensitiveNumbersUnderIdentifierLabels(test *testing.T) {
	redactor := NewRedactor(envFunc(nil), nil)
	report := Build(KindPanic,
		"order_id: 4111 1111 1111 1111; invoice number: 219-54-6780",
		"商品番号：１２３４－５６７８－９０１８",
		Meta{}, redactor, time.Now(),
	)
	path, err := Spool(test.TempDir(), report)
	if err != nil {
		test.Fatal(err)
	}
	saved, _, err := ReadReport(path)
	if err != nil {
		test.Fatal(err)
	}
	if saved.Message != "order_id: [PII:CREDIT_CARD]; invoice number: [PII:US_SSN]" ||
		saved.Stack != "商品番号：[PII:JP_MY_NUMBER]" {
		test.Errorf("spooled message = %q, stack = %q", saved.Message, saved.Stack)
	}
}

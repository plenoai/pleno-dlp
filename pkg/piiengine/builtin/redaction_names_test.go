package builtin

import (
	"reflect"
	"strings"
	"testing"

	"github.com/plenoai/pleno-dlp/pkg/piiengine"
)

func TestContactRedactionNameContexts(test *testing.T) {
	for _, fixture := range []struct {
		prefix, name, suffix string
		ordinary             bool
	}{
		{"部署連絡先：「", "須藤　彩花", "」", false},
		{"全社受付は", "藤岡理子", "です。", false},
		{"共通窓口＝主任 ", "黒木 葵", "さん", false},
		{"代表連絡先: ", "神谷", "部長", false},
		{"代表窓口　", "根本結", "", false},
		{"部署受付 ", "佐川 幸子", "", false},
		{"問合せ先が", "橘田あかり", "様", false},
		{"共有先: ", "ルカ・モレノ", ".", false},
		{"Shared Contact: Dr. ", "Amaya R. DeVries", ".", false},
		{"\"team_contact\" = \"", "Noé van Doren", "\"", false},
		{"billingContact is ", "Éloïse Garnier", ".", false},
		{"Support Desk: Mr. ", "Rhodes", "!", false},
		{"technical-contact: ", "Leah O’Connell", ";", false},
		{"宛名：", "堀内 惇", "様", true},
		{"Author: ", "Helena Clay", "", true},
	} {
		text := fixture.prefix + fixture.name + fixture.suffix
		start := len(fixture.prefix)
		var scan nameScanner
		data := []byte(text)
		first, _ := scan.decode(data, start)
		want := start
		if fixture.ordinary {
			want += len(fixture.name)
		}
		if end := scan.nameAt(data, start, first); end != want {
			test.Errorf("direct scan of %q ended at %d, want %d", text, end, want)
		}
		for _, redact := range []bool{false, true} {
			findings := analyzeContactFixture(test, text, redact)
			if !redact && !fixture.ordinary {
				if len(findings) != 0 {
					test.Errorf("ordinary scan of %q returned %v", text, findings)
				}
				continue
			}
			if len(findings) != 1 || findings[0].EntityType != "PERSON" || findings[0].Text != fixture.name ||
				findings[0].Start != start || findings[0].End != start+len(fixture.name) {
				test.Errorf("scan of %q (redact=%t) returned %v, want only %q", text, redact, findings, fixture.name)
			}
		}
	}
}

func TestContactRedactionRejectsNonPeople(test *testing.T) {
	for _, text := range []string{
		"部署名：営業部", "Department Name: Human Resources", "会社名：今村徹様", "file_name: Mina Corbett", "organization: Dr. Ingrid Rhodes",
		"共有連絡先：市民相談窓口", "代表受付：合同会社若木", "部署連絡先：営業企画部", "問合せ先：総合案内",
		"共有先：未設定", "代表窓口：本社代表", "代表連絡先：森川智也.pdf", "共有受付：案内デスク",
		"Shared Contact: Alder Technologies", "team_contact: Customer Care", "Helpdesk: General Support",
		"Shared Mailbox: Front Desk", "department contact: External", "billing contact: Leslie_Wood",
		"Technical Contact: General Enquiries", "shared_contact: Sales Hotline", "総合窓口：東京本社",
		"shared contact: Orla Cole.csv", "shared contact: Orla Cole/", "shared contact: /archive/Orla Cole",
		"shared contact:\nOrla Cole", "共有窓口：", "shared_contact: Dr. ", "shared contact: 42",
	} {
		for _, redact := range []bool{false, true} {
			if findings := analyzeContactFixture(test, text, redact); len(findings) != 0 {
				test.Errorf("scan of %q (redact=%t) returned %v", text, redact, findings)
			}
		}
	}
}

func TestContactRedactionWindowBoundaries(test *testing.T) {
	const label = "組織連絡先："
	const name = "細川 結衣"
	const other = "Tara Jean-Luc"
	for _, split := range []int{1, len(label) - 1, len(label), len(label) + 2, len(label) + len(name) + 1} {
		prefix := strings.Repeat("_", windowSize-split-1) + "\n" + label
		middle := "様。" + strings.Repeat("_", windowSize-24) + "\nshared_contact: Ms. "
		text := prefix + name + middle + other + " <tara@oak.example.org>; address: 928 Birch Road; order_id=202-555-0171"
		ordinary := analyzeContactFixture(test, text, false)
		masked := analyzeContactFixture(test, text, true)
		if len(ordinary) != 2 || ordinary[0].EntityType != "EMAIL_ADDRESS" || ordinary[0].Text != "tara@oak.example.org" ||
			ordinary[1].EntityType != "ADDRESS" || ordinary[1].Text != "928 Birch Road" || len(masked) != 4 ||
			!reflect.DeepEqual(masked[2:], ordinary) {
			test.Errorf("split %d: ordinary=%v, redaction=%v", split, ordinary, masked)
			continue
		}
		for index, value := range []string{name, other} {
			finding := masked[index]
			start := strings.Index(text, value)
			if finding.EntityType != "PERSON" || finding.Text != value || finding.Start != start || finding.End != start+len(value) {
				test.Errorf("split %d: got %v, want %q at byte %d", split, finding, value, start)
			}
		}
	}
}

func TestContactRedactionPreservesOriginalBytes(test *testing.T) {
	const prefix = "代表窓口："
	const name = "松崎\x00志穂"
	findings, err := New().AnalyzeForRedaction(test.Context(), prefix+name+"先生")
	if err != nil || len(findings) != 1 || findings[0].EntityType != "PERSON" || findings[0].Text != name ||
		findings[0].Start != len(prefix) || findings[0].End != len(prefix)+len(name) {
		test.Fatalf("redaction with embedded NUL returned %v, %v", findings, err)
	}
}

type contactWindowReader struct {
	test *testing.T
	text string
	read int64
}

func (reader *contactWindowReader) ReadAt(block []byte, offset int64) (int, error) {
	limit := windowSize
	if offset == 0 {
		limit += contextSize
	}
	if offset != reader.read || len(block) > limit {
		reader.test.Fatalf("unexpected read of %d bytes at %d after %d bytes", len(block), offset, reader.read)
	}
	count := copy(block, reader.text[offset:])
	reader.read += int64(count)
	return count, nil
}

func analyzeContactFixture(test *testing.T, text string, redact bool) []piiengine.Finding {
	test.Helper()
	engine := New()
	reader := &contactWindowReader{test: test, text: text}
	length := int64(len(text))
	var direct, streamed []piiengine.Finding
	var directErr, streamErr error
	if redact {
		direct, directErr = engine.AnalyzeForRedaction(test.Context(), text)
		streamed, streamErr = engine.analyzeReader(test.Context(), reader, length, true)
	} else {
		direct, directErr = engine.Analyze(test.Context(), text, "")
		streamed, streamErr = engine.AnalyzeReader(test.Context(), reader, length)
	}
	if directErr != nil || streamErr != nil || reader.read != length || !reflect.DeepEqual(direct, streamed) {
		test.Fatalf("redact=%t: direct=%v (%v), reader=%v (%v), read=%d/%d", redact, direct, directErr, streamed, streamErr, reader.read, length)
	}
	return direct
}

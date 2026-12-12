package builtin

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/plenoai/pleno-dlp/pkg/piiengine"
)

func TestMixedInput(t *testing.T) {
	text := `氏名：山田 太郎 住所：〒100-0001 東京都千代田区千代田1-1、電話: 090-1234-5678。
My name is Alice Smith. Email: <alice.smith+home@example.co.jp>. Address: 123 Main St, Boston, MA 02108, tel: +1 (415) 555-0123.
SSN: 123-45-6789; マイナンバー：１２３４－５６７８－９０１８; card: 4111 1111 1111 1111.
{"name":"李明","email":"alice.smith+home@example.co.jp"}`
	want := []struct{ kind, raw string }{
		{"PERSON", "山田 太郎"}, {"ADDRESS", "〒100-0001 東京都千代田区千代田1-1"}, {"PHONE_NUMBER", "090-1234-5678"},
		{"PERSON", "Alice Smith"}, {"EMAIL_ADDRESS", "alice.smith+home@example.co.jp"}, {"ADDRESS", "123 Main St, Boston, MA 02108"},
		{"PHONE_NUMBER", "+1 (415) 555-0123"}, {"US_SSN", "123-45-6789"}, {"JP_MY_NUMBER", "１２３４－５６７８－９０１８"},
		{"CREDIT_CARD", "4111 1111 1111 1111"}, {"PERSON", "李明"}, {"EMAIL_ADDRESS", "alice.smith+home@example.co.jp"},
	}
	engine := New()
	for _, language := range []string{"", "ja", "en"} {
		got, err := engine.Analyze(t.Context(), text, language)
		if err != nil || len(got) != len(want) {
			t.Fatalf("%q: %v, %v", language, got, err)
		}
		lastEnd := 0
		for index, match := range got {
			expected := want[index]
			start := lastEnd + strings.Index(text[lastEnd:], expected.raw)
			if match.EntityType != expected.kind || match.Text != expected.raw || match.Start != start || match.End != start+len(expected.raw) ||
				text[match.Start:match.End] != expected.raw || !utf8.ValidString(match.Text) || match.Score <= 0 || match.Score > 1 {
				t.Errorf("match %d = %+v, want %+v at %d", index, match, expected, start)
			}
			lastEnd = match.End
		}
	}
}

func TestShapes(t *testing.T) {
	engine := New()
	for _, test := range []struct{ prefix, raw, suffix, kind string }{
		{"連絡：", "o'brien@example.test", "。", "EMAIL_ADDRESS"},
		{"email='", "sam@acme.co", "'", "EMAIL_ADDRESS"},
		{"", "03-1234-5678", "です", "PHONE_NUMBER"},
		{"", "045-234-5678", "", "PHONE_NUMBER"},
		{"", "0123-45-6789", "", "PHONE_NUMBER"},
		{"", "050-1234-5678", "", "PHONE_NUMBER"},
		{"", "＋８１（０）９０－１２３４－５６７８", "", "PHONE_NUMBER"},
		{"", "+81 3 1234 5678", "", "PHONE_NUMBER"},
		{"電話番号は", "0312345678", "。", "PHONE_NUMBER"},
		{"", "09012345678", "", "PHONE_NUMBER"},
		{"", "(212) 555-0123", "", "PHONE_NUMBER"},
		{"", "212.555.0187", ".", "PHONE_NUMBER"},
		{"", "+14155550123", "", "PHONE_NUMBER"},
		{"phone_number=", "4155550123", "", "PHONE_NUMBER"},
		{"Social security number: ", "123456789", "", "US_SSN"},
		{"個人番号=", "123456789018", "", "JP_MY_NUMBER"},
		{"", "1234-5678-9018", "", "JP_MY_NUMBER"},
		{"", "3782 822463 10005", "", "CREDIT_CARD"},
		{"", "5555555555554444", "", "CREDIT_CARD"},
		{"", "４１１１　１１１１　１１１１　１１１１", "", "CREDIT_CARD"},
		{"", "3566002020360505", "", "CREDIT_CARD"},
		{"氏名は", "佐藤愛", "です。", "PERSON"},
		{"連絡先：", "田中一郎", "さん", "PERSON"},
		{"氏名: ", "森 泉", "様", "PERSON"},
		{"お名前：", "山本さくら", "さん", "PERSON"},
		{"Name: ", "Li", "", "PERSON"},
		{"My name is ", "Hannah", ".", "PERSON"},
		{"Name: ", "Alice B. Johnson", " Phone:", "PERSON"},
		{"full_name: ", "Mary-Jane O'Neill", "", "PERSON"},
		{"住所は", "大阪府大阪市北区梅田1丁目2番3号", "です。", "ADDRESS"},
		{"", "〒150-0001 東京都渋谷区神宮前１−２−３", "", "ADDRESS"},
		{"I live at ", "1600 Pennsylvania Avenue NW, Washington, DC 20500", ".", "ADDRESS"},
	} {
		text := test.prefix + test.raw + test.suffix
		got, err := engine.Analyze(t.Context(), text, "")
		if err != nil || len(got) != 1 || got[0].EntityType != test.kind || got[0].Text != test.raw || got[0].Start != len(test.prefix) {
			t.Errorf("%q: got %v, %v, want %s %q", text, got, err, test.kind, test.raw)
		}
	}
}

func TestRejectMalformedAndAmbiguous(t *testing.T) {
	engine := New()
	for _, text := range []string{
		"", "binary\x00hello@company.test", "@example.com", "foo@localhost", "foo@@domain.test", "foo..bar@domain.test",
		"x@-bad.test", "x@bad-.test", "x@invalid.t", "user@bad..test", "user@host.123", strings.Repeat("x", 65) + "@example.com",
		"US_SSN: 666-12-3456", "000-12-3456", "900-12-3456", "123-00-6789", "123-45-0000", "123456789", "SSN: 0123-45-6789",
		"123-45-67890", "000-1234-5678", "011-1111-1111", "12-345-6789", "123-555-0123", "415-055-0123", "911-555-0123",
		"415-911-0123", "4155550123", "x090-1234-5678", "090-1234-5678x", "415.555.0123.4", "192.168.1.10", "2026-12-12T12:13:14",
		"order_id: 123-45-6789", "SKU: 09012345678", "id=4111111111111111", "id=1234-5678-9018", "注文番号 123456789018", "Order number: 123-45-6789",
		"123456789018", "マイナンバー: 123456789012", "個人番号：００００００００００００", "1234-5678-9017", "カード番号: 4111 1111 1111 1112",
		"0000000000000000", "1234567812345670", "x4111111111111111", "4111111111111111x", "41111111111111112",
		"Alice Smith and 東京", "Name: Build Server", "Company Name: Green Deer", "Name: API", "Name: 未設定", "氏名を入力", "住所：東京都",
		"住所: 2026-04-13", "Address: 192.168.1.1", "Address: 404 Not Found", "address = localhost:3000", "name: 田中株式会社",
	} {
		got, err := engine.Analyze(t.Context(), text, "")
		if err != nil || len(got) != 0 {
			t.Errorf("%q: unexpected %v, %v", text, got, err)
		}
	}
}

type boundedReader struct {
	reader io.ReaderAt
	next   int64
	cancel context.CancelFunc
}

func (reader *boundedReader) ReadAt(buffer []byte, offset int64) (int, error) {
	if offset != reader.next || len(buffer) > windowSize+2*contextSize {
		return 0, errors.New("oversized or nonsequential read")
	}
	if reader.cancel != nil {
		reader.cancel()
	}
	count, err := reader.reader.ReadAt(buffer, offset)
	reader.next += int64(count)
	return count, err
}

func TestReaderWindowBoundaries(t *testing.T) {
	engine := New()
	for _, fixture := range []string{"氏名：山田花子", "住所は東京都千代田区千代田1-1", "mail:alice.smith@example.co.jp", " +81-90-1234-5678", "マイナンバー: １２３４−５６７８−９０１８", " My name is Alex Green"} {
		single, err := engine.Analyze(t.Context(), fixture, "")
		if err != nil || len(single) != 1 {
			t.Fatalf("invalid fixture %q: %v, %v", fixture, single, err)
		}
		for _, split := range []int{1, single[0].Start, single[0].Start + 1, len(fixture) / 2, len(fixture) - 1} {
			var text strings.Builder
			var want []piiengine.Finding
			for boundary := windowSize; boundary <= 3*windowSize; boundary += windowSize {
				text.WriteString(strings.Repeat("x", boundary-text.Len()-split-1))
				text.WriteByte(' ')
				match := single[0]
				match.Start += text.Len()
				match.End += text.Len()
				want = append(want, match)
				text.WriteString(fixture)
				text.WriteByte('\n')
			}
			reader := &boundedReader{reader: strings.NewReader(text.String())}
			got, err := engine.AnalyzeReader(t.Context(), reader, int64(text.Len()))
			if err != nil || reader.next != int64(text.Len()) || !slices.Equal(got, want) {
				t.Errorf("%q split %d: got %v, %v; want %v", fixture, split, got, err, want)
			}
			buffered, err := engine.Analyze(t.Context(), text.String(), "")
			if err != nil || !slices.Equal(got, buffered) {
				t.Fatalf("buffered disagrees with reader: %v, %v", buffered, err)
			}
		}
	}
}

func TestReaderErrorsAndCancellation(t *testing.T) {
	engine := New()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	block := strings.Repeat("x", windowSize+contextSize)
	reader := &boundedReader{reader: strings.NewReader(block), cancel: cancel}
	if got, err := engine.AnalyzeReader(ctx, reader, 1<<30); !errors.Is(err, context.Canceled) || len(got) != 0 || reader.next != int64(len(block)) {
		t.Fatalf("cancellation: result=%v, bytes=%d, error=%v", got, reader.next, err)
	}
	if got, err := engine.Analyze(ctx, "alice@company.test", ""); !errors.Is(err, context.Canceled) || len(got) != 0 {
		t.Fatalf("pre-canceled: got %v, %v", got, err)
	}
	short := "alice@company.test" + block
	if got, err := engine.AnalyzeReader(t.Context(), strings.NewReader(short), int64(len(short)+1)); !errors.Is(err, io.ErrUnexpectedEOF) || len(got) != 0 {
		t.Fatalf("truncated: got %v, %v", got, err)
	}
	if _, err := engine.AnalyzeReader(t.Context(), nil, -1); err == nil {
		t.Fatal("invalid reader accepted")
	}
}

func BenchmarkSparseReader(b *testing.B) {
	text := strings.Repeat("ordinary text without identifiers.\n", 250000) + "氏名: 李明"
	engine := New()
	reader := strings.NewReader(text)
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	for b.Loop() {
		if findings, err := engine.AnalyzeReader(b.Context(), reader, int64(len(text))); err != nil || len(findings) != 1 {
			b.Fatalf("got %v, %v", findings, err)
		}
	}
}

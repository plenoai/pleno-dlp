package builtin

import (
	"strings"
	"testing"

	"github.com/plenoai/pleno-dlp/pkg/piiengine"
)

func TestContactBoundaries(test *testing.T) {
	for _, example := range []struct {
		prefix string
		raw    string
		suffix string
		kind   string
	}{
		{"折返し先（", "090-0000-0101", "）へ。", "PHONE_NUMBER"},
		{"Please call (", "(212) 555-0101", ").", "PHONE_NUMBER"},
		{"Fax number: 【", "2125550101", "】.", "PHONE_NUMBER"},
		{"You can reach me at ", "2125550101", ".", "PHONE_NUMBER"},
		{"電話番号は『", "0312340101", "』です。", "PHONE_NUMBER"},
		{"The phone number is ", "2125550101", " (office).", "PHONE_NUMBER"},
		{"Call ", "212-555-0101", "x42.", "PHONE_NUMBER"},
		{"Call ", "212-555-0101", "ext.42, please.", "PHONE_NUMBER"},
		{"お問い合わせ：", "0120-000-101", "（平日）", "PHONE_NUMBER"},
		{"お問い合わせ：", "0120-000-101", "（24時間受付）", "PHONE_NUMBER"},
		{"折返し先：", "03-1234-0101", "(２階窓口)", "PHONE_NUMBER"},
		{"折返し先：", "03-1234-0101", "（2階（北口）受付）", "PHONE_NUMBER"},
		{"電話番号：", "0312340101", "（9:00から受付）", "PHONE_NUMBER"},
		{"窓口は", "(0570) 000-101", "。", "PHONE_NUMBER"},
		{"窓口は", "0800-000-0101", "。", "PHONE_NUMBER"},
		{"窓口は", "011-812-0101", "。", "PHONE_NUMBER"},
		{"連絡先：", "(03)-1234-0101", "です", "PHONE_NUMBER"},
		{"International: ", "+81 (3) 1234-0101", ".", "PHONE_NUMBER"},
		{"International: ", "+81 (03) 1234-0101", ".", "PHONE_NUMBER"},
		{"International: ", "+81-090-0000-0101", ".", "PHONE_NUMBER"},
		{"International: ", "+81 (120) 000-101", ".", "PHONE_NUMBER"},
		{"International: ", "00 81 90 0000 0101", ".", "PHONE_NUMBER"},
		{"From North America: ", "011-81 (0) 90-0000-0101", ".", "PHONE_NUMBER"},
		{"海外宛て：", "010-1-212-555-0101", "です。", "PHONE_NUMBER"},
		{"海外宛て：", "００１−２１２−５５５−０１０１", "。", "PHONE_NUMBER"},
		{"Name: Example Tester <", "a!b/c=d^e@example.test", ">.", "EMAIL_ADDRESS"},
		{"宛先 <", "email=tag&desk?ops@example.test", ">", "EMAIL_ADDRESS"},
		{"宛先＜ ", "to=tag@example.test", " ＞", "EMAIL_ADDRESS"},
		{"宛先：", "desk!email=alerts@example.test", "。", "EMAIL_ADDRESS"},
		{"宛先：", "desk?to=alerts@example.test", "。", "EMAIL_ADDRESS"},
		{"宛先：", "desk&phone=alerts@example.test", "。", "EMAIL_ADDRESS"},
		{"送信先は「", "editor+test@example.test", "」です。", "EMAIL_ADDRESS"},
		{"メールは", "notes@example.test", "です。", "EMAIL_ADDRESS"},
		{"メール=<", "notes@example.xn--zckzah", ">", "EMAIL_ADDRESS"},
		{"Try ", "notes@example.test", "...", "EMAIL_ADDRESS"},
		{"email='", "o'example@example.test", "'", "EMAIL_ADDRESS"},
		{"Address: ", "'example@example.test", ".", "EMAIL_ADDRESS"},
		{"email=", "note=tag@example.test", ", please", "EMAIL_ADDRESS"},
		{"customerEmail=", "a.person@example.invalid", "", "EMAIL_ADDRESS"},
		{"mail=", "person@example.invalid", "", "EMAIL_ADDRESS"},
		{"顧客番号：", "4111 1111 1111 1111", "", "CREDIT_CARD"},
		{"accountId=", "123-45-6789", "", "US_SSN"},
		{"tracking number: ", "1234-5678-9018", "", "JP_MY_NUMBER"},
		{"連絡先 `<", `"sample team"@example.test`, ">`", "EMAIL_ADDRESS"},
		{"Address: ", `"left \"quote\" @ example"@example.test`, ".", "EMAIL_ADDRESS"},
		{"Address: ", `"inner@example.test more"@example.test`, ".", "EMAIL_ADDRESS"},
		{"recipient=", `"inner@example.test more"@example.test`, ".", "EMAIL_ADDRESS"},
		{`"`, "inner@example.test", ` more"@invalid..test`, "EMAIL_ADDRESS"},
		{`"`, "inner@example.test", ` more"@example.test_suffix`, "EMAIL_ADDRESS"},
		{`label"`, "inner@example.test", ` more"@example.test`, "EMAIL_ADDRESS"},
		{"Address: ", `"desk 212-555-0101 line"@example.test`, ".", "EMAIL_ADDRESS"},
		{"Address: ", "212-555-0101!sample@example.test", ".", "EMAIL_ADDRESS"},
		{"Address: **", "notes@example.test", "**", "EMAIL_ADDRESS"},
		{"Address: __", "notes@example.test", "__", "EMAIL_ADDRESS"},
		{"Address: |", "notes@example.test", "|", "EMAIL_ADDRESS"},
		{"Address: ```", strings.Repeat("a", 64) + "@example.test", "```", "EMAIL_ADDRESS"},
	} {
		input := example.prefix + example.raw + example.suffix
		findings, err := New().Analyze(test.Context(), input, "")
		start, end := len(example.prefix), len(example.prefix)+len(example.raw)
		if err != nil || len(findings) != 1 || findings[0].EntityType != example.kind || findings[0].Start != start || findings[0].End != end || findings[0].Text != input[start:end] {
			test.Errorf("%q: got %v, %v; want %s %q at bytes [%d,%d)", input, findings, err, example.kind, example.raw, start, end)
		}
	}
}

func TestRejectContactFragments(test *testing.T) {
	for _, input := range []string{
		"orderId=(090-0000-0101)", "tracking number is [212-555-0101]", "会員番号は【09000000101】",
		"ＩＤ090-0000-0101", "212-555-0101Ｘ", "212-555-0101extId", "212-555-0101x1234567",
		"212-555-0101.2", "212-555-0101(2)", "2125550101", "alpha.212-555-0101", "abc-090-0000-0101",
		"03-1234-0101（２４）", "0120-000-101（24時間受付", "会員番号：090-0000-0101（2階窓口）",
		"id=(+1 212-555-0101)", "id=(00 1 212-555-0101)", "+82 (212) 555-0101", "+81 0120-000-10",
		"a..b@example.test", "a@example.test_internal", "_a@example.test_internal", "a@example..test...", "a@example.test@other.test",
		`"wrong"@example..test`, "\"line\nbreak\"@example.test",
		strings.Repeat("a", 65) + "@example.test", "a@" + strings.Repeat("x", 64) + ".test",
	} {
		findings, err := New().Analyze(test.Context(), input, "")
		if err != nil || len(findings) != 0 {
			test.Errorf("%q: unexpected %v, %v", input, findings, err)
		}
	}
}

func TestAdjacentContactAddresses(test *testing.T) {
	const first, second = "one@example.test", "two@example.test"
	for _, separator := range []string{"|", "/", ",", "、"} {
		input := first + separator + second
		findings, err := New().Analyze(test.Context(), input, "")
		if err != nil || len(findings) != 2 || findings[0].Text != first || findings[1].Text != second || findings[1].Start != len(first)+len(separator) {
			test.Errorf("%q: got %v, %v", input, findings, err)
		}
	}
}

func TestKeyedContactAddresses(test *testing.T) {
	const first, second, third = "one+tag@example.test", "two=part@example.test", "three@example.test"
	for _, example := range []struct {
		input string
		want  []string
	}{
		{"https://portal.test/contact?to=" + first + "&cc=" + second + "&bcc=" + third, []string{first, second, third}},
		{"https://portal.test/contact?lookup=active&candidate=" + first + "&x=" + second, []string{first, second}},
		{"URL=https://portal.test/" + strings.Repeat("x", 400) + "?to=" + first + "&to=" + second, []string{first, second}},
		{"//portal.test/contact?to=" + first + "," + second + "&cc=" + third, []string{first, second, third}},
		{"mailto:" + first + "?cc=" + second + "&bcc=" + third, []string{first, second, third}},
		{"to=" + first + "&cc=" + second, []string{first, second}},
		{"recipient=" + first + ", reply-to=" + second, []string{first, second}},
		{"recipients=" + first + " replyTo=" + second, []string{first, second}},
	} {
		findings, err := New().Analyze(test.Context(), example.input, "")
		if err != nil || len(findings) != len(example.want) {
			test.Errorf("%q: got %v, %v, want %v", example.input, findings, err, example.want)
			continue
		}
		for index, raw := range example.want {
			start := strings.Index(example.input, raw)
			finding := findings[index]
			if finding.EntityType != "EMAIL_ADDRESS" || finding.Text != raw || finding.Start != start || finding.End != start+len(raw) {
				test.Errorf("%q: got %+v, want %q at byte %d", example.input, finding, raw, start)
			}
		}
	}
}

func TestMalformedContactBoundaries(test *testing.T) {
	const card = "４０００－００００－００００－０００２"
	const myNumber = "1000-0000-0005"
	for _, example := range []struct {
		name  string
		input string
		split string
		raw   string
		kind  string
	}{
		{"unclosed mailbox", `配送先：<"night, queue dispatch@example.test>`, "dispatch", "", ""},
		{"escaped mailbox quote", `配送先：＜ "desk \"west\"　fragment@example.test \" ＞`, "fragment", "", ""},
		{"closed quote with invalid domain", `配送先：<"desk fallback@example.test shift"@invalid..test>`, "fallback", "fallback@example.test", "EMAIL_ADDRESS"},
		{"unclosed CSV field", `queue,"pending dispatch,plain@example.test`, "plain", "plain@example.test", "EMAIL_ADDRESS"},
		{"unclosed JSON value", `{"memo":"waiting for recovery@example.test`, "recovery", "recovery@example.test", "EMAIL_ADDRESS"},
		{"independent angle address", `配送先：<"night fragment@example.test, <relay@example.test>`, "relay", "relay@example.test", "EMAIL_ADDRESS"},
		{"independent keyed address", `配送先：<"night fragment@example.test>; cc=backup@example.test`, "backup", "backup@example.test", "EMAIL_ADDRESS"},
		{"independent address in list", `配送先：<"north piece@example.test, visible@example.test>`, "visible", "visible@example.test", "EMAIL_ADDRESS"},
		{"independent address after mailbox", `配送先：<"north piece@example.test> overflow@example.test`, "overflow", "overflow@example.test", "EMAIL_ADDRESS"},
		{"card with note", "カード番号：" + card + "（２階窓口）", "０００２", card, "CREDIT_CARD"},
		{"my number with note", "個人番号：" + myNumber + "(2回目の登録)", "登録", myNumber, "JP_MY_NUMBER"},
		{"numeric card suffix", "カード番号：" + card + "（２３）", "０００２", "", ""},
		{"annotated identifier", "id=" + card + "（２階窓口）", "０００２", "", ""},
	} {
		test.Run(example.name, func(caseTest *testing.T) {
			engine := New()
			check := func(test *testing.T, input string, findings []piiengine.Finding, err error) {
				test.Helper()
				count := 0
				if example.raw != "" {
					count = 1
				}
				if err != nil || len(findings) != count {
					test.Fatalf("got %v, %v; want %d findings", findings, err, count)
				}
				if count != 0 {
					start := strings.Index(input, example.raw)
					end := start + len(example.raw)
					finding := findings[0]
					if finding.EntityType != example.kind || finding.Text != example.raw || finding.Start != start || finding.End != end {
						test.Errorf("got %+v; want %s %q at bytes [%d,%d)", finding, example.kind, example.raw, start, end)
					}
				}
			}
			caseTest.Run("unit", func(unit *testing.T) {
				findings, err := engine.Analyze(unit.Context(), example.input, "")
				check(unit, example.input, findings, err)
			})
			caseTest.Run("reader", func(stream *testing.T) {
				boundary := strings.Index(example.input, example.split)
				for _, split := range []int{boundary, boundary + len(example.split)/2} {
					input := strings.Repeat("x", windowSize-split-1) + "\n" + example.input
					reader := &boundedReader{reader: strings.NewReader(input)}
					findings, err := engine.AnalyzeReader(stream.Context(), reader, int64(len(input)))
					check(stream, input, findings, err)
				}
			})
		})
	}
}

func TestSparseContactInput(test *testing.T) {
	const fixture = "連絡窓口は平日稼働。 Build 2026-12-12, revision (14), mode=normal.\n"
	const email = "team!notes@example.test"
	const phone = "+81 (3) 1234-0101"
	prefixLength := windowSize - len("メール：") - len(email)/2
	prefix := strings.Repeat(fixture, prefixLength/len(fixture))
	prefix += strings.Repeat("x", prefixLength-len(prefix))
	input := prefix + "メール：" + email + "\n" + strings.Repeat(fixture, 1<<15) + "電話：" + phone + "。"
	engine := New()
	reader := strings.NewReader(input)
	allocations := testing.AllocsPerRun(3, func() {
		findings, err := engine.AnalyzeReader(test.Context(), reader, int64(len(input)))
		if err != nil || len(findings) != 2 {
			test.Fatalf("got %v, %v", findings, err)
		}
		for index, raw := range []string{email, phone} {
			finding := findings[index]
			start := strings.Index(input, raw)
			if finding.Text != raw || finding.Start != start || finding.End != start+len(raw) {
				test.Fatalf("got %+v, want %q at byte %d", finding, raw, start)
			}
		}
	})
	test.Logf("%d-byte sparse input, %.0f allocations per scan", len(input), allocations)
	if allocations > 32 {
		test.Fatalf("sparse input used %.0f allocations per scan", allocations)
	}
}

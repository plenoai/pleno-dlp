package builtin

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestNamesInBusinessText(test *testing.T) {
	for _, example := range []struct {
		text  string
		names []string
	}{
		{"承認者＝霧野 灯、送信者: 芹川ひより様", []string{"霧野 灯", "芹川ひより"}},
		{"お名前：はるか。担当はすずさんです。", []string{"はるか", "すず"}},
		{"私の名前は篠森 紬です。はじめまして、野枝梢と申します。", []string{"篠森 紬", "野枝梢"}},
		{"窓口の雨宮 新さんに日程を共有した。", []string{"雨宮 新"}},
		{"当日は仲瀬澪が参加し、折原綾へ連絡します。", []string{"仲瀬澪", "折原綾"}},
		{"深鳥夏が当日の進行を担当します。楠野部長に相談しました。", []string{"深鳥夏", "楠野"}},
		{"お疲れさまです。服部様、渡部氏に確認をお願いします。", []string{"服部", "渡部"}},
		{"契約者: エリサ・デ・ルナ。アレク・ノヴァクさんにも共有。", []string{"エリサ・デ・ルナ", "アレク・ノヴァク"}},
		{"Reviewer = ‘Nora Fields’ | given_name: Élodie | family-name: O’Neill", []string{"Nora Fields", "Élodie", "O’Neill"}},
		{"Dear Mina, please contact Eva van der Meer for the handoff.", []string{"Mina", "Eva van der Meer"}},
		{"Reviewed by Inez M. Rowan. Dr. Leila D'Arcy also attended.", []string{"Inez M. Rowan", "Leila D'Arcy"}},
		{"The coordinator is Owen Vale and Iris Bell will review the draft.", []string{"Owen Vale", "Iris Bell"}},
		{"Niamh Vale’s response arrived.\nBest regards,\nOrla Finch", []string{"Niamh Vale", "Orla Finch"}},
		{"Please ask 桐野楓さん。ReviewerはClara Finch。穂坂渚 will review the notes.", []string{"桐野楓", "Clara Finch", "穂坂渚"}},
		{"森谷灯がreviewed the draft. Miles Wadeさんが確認しました。", []string{"森谷灯", "Miles Wade"}},
		{"Name: LENA FINCH Phone Number: (212) 555-0148", []string{"LENA FINCH"}},
		{"**Author:** Mira Hazel. **担当者**：朝野 碧。", []string{"Mira Hazel", "朝野 碧"}},
		{"{\"full_name\":\"Mary-Jane Vale\",\"recipient\":\"井草　凛\"}", []string{"Mary-Jane Vale", "井草　凛"}},
		{"{\"firstName\":\"Esme\",\"familyName\":\"Firth\",\"repositoryName\":\"Lunar Orchard\"}", []string{"Esme", "Firth"}},
		{"Name: Dr. Nora Vale. Nora Vale confirmed the follow-up.", []string{"Nora Vale", "Nora Vale"}},
		{"連絡先：柚原律。担当：灯", []string{"柚原律"}},
	} {
		test.Run(example.text, func(test *testing.T) {
			assertDetectedNames(test, example.text, example.names)
		})
	}
}

func TestNamesInFirstPersonIntroductions(test *testing.T) {
	for _, example := range []struct {
		text  string
		names []string
	}{
		{"担当者は江頭です。", []string{"江頭"}},
		{"私は江頭です。", []string{"江頭"}},
		{"私は江頭太郎です。", []string{"江頭太郎"}},
		{"私は山田太郎です。", []string{"山田太郎"}},
		{"わたしは佐々木です。僕は長谷川 翔でした。", []string{"佐々木", "長谷川 翔"}},
		{"俺は高橋です！当方は中村でございます。", []string{"高橋", "中村"}},
		{"私、江頭です。俺、山田です。", []string{"江頭", "山田"}},
		{"私は林 健太です。私は山田エリカです。", []string{"林 健太", "山田エリカ"}},
		{"私は江頭と申します。僕は篠森紬といいます。", []string{"江頭", "篠森紬"}},
		{"私、篠森紬です。", []string{"篠森紬"}},
		{"私は学生です。私は担当です。私は元気です。", nil},
		{"私、学生です。私、担当です。僕、元気です。", nil},
		{"僕は賛成です。俺は無理です。わたしは会社員です。当方は法人です。", nil},
		{"私は山口出身です。私は福島県民です。僕は千葉在住です。私は田中推しです。", nil},
		{"私は林業です。私は南側です。私は山田の弟です。", nil},
		{"私は江頭、と書かれた札を見た。ここは山田です。", nil},
	} {
		test.Run(example.text, func(test *testing.T) {
			assertDetectedNames(test, example.text, example.names)
		})
	}
}

func TestNamesInFirstPersonIntroductionsAcrossWindows(test *testing.T) {
	const clause = "私は江頭太郎です。"
	for split := 1; split < len(clause); split++ {
		padding := windowSize - split - 1
		prefix := strings.Repeat("語", padding/3) + strings.Repeat(" ", padding%3) + "\n"
		assertDetectedNames(test, prefix+clause, []string{"江頭太郎"})
	}
}

func TestNamesRejectOrganizationsAndSharedFields(test *testing.T) {
	for _, text := range []string{
		"Company name: Cedar Bridge. Workflow Name: Autumn Cloud. Display Name: Iona Bright.",
		"Support Contact: Blue Bay. Shared Mailbox: Cedar Fox.",
		"Customer Name: Cloud Gateway. Reviewer: Quality Assurance. Owner: Human Resources.",
		"Contact: Service Desk. Sender: Red Elm Ltd. Assignee: OAuth Gateway.",
		"Please contact Desktop Support regarding the rollout.",
		"Dear Operations Team, the notice was sent. Build System approved the release.",
		"Lunar Orchard and Rowan Falls are entries in the test fixture.",
		"ご担当：合同会社青浜。部署名は秋川楓。連絡先：東西営業部。宛名：北浜カスタマーサポート窓口。",
		"会社の名前は青雲。会社名：楓原工芸。受付窓口：さくら。",
		"情報企画室が担当します。品質管理部から連絡を入れます。運用監査課へ確認してください。",
		"仕様書が承認されたので、共有資料を確認する。ログを報告し、画面のレビューを行う。",
		"本日は議事録を確認する。総務部長へ連絡。Name: Widget().",
		"Name: Open Source. Name: Functional Testing. 共通連絡先：楓島泉。宛名：北野市役所。",
		"連絡先：未設定。氏名は匿名です。お客様に連絡しました。みなさん、ありがとうございます。",
		"夏秋冬春。冬春夏秋。連絡先のシステムを更新。",
		"Contact: Ada.Rivers@example.test. Reviewer: Oak_Birch. Name: Clara/Hale.",
		"Assigned to ivy.river@example.test. Owner: Riva Rock@example.test.",
	} {
		test.Run(text, func(test *testing.T) {
			assertDetectedNames(test, text, nil)
		})
	}
}

func TestNamesBeforeSlashDelimiters(test *testing.T) {
	for _, example := range []struct {
		text  string
		names []string
	}{
		{"氏名：槙野 紗月 / Reviewer: Tilda Frost / phone: 555-0136", []string{"槙野 紗月", "Tilda Frost"}},
		{"Name: Isolde Wren/ 連絡先：朝霧弥生／ 住所：霧港市", []string{"Isolde Wren", "朝霧弥生"}},
		{"担当：朝霧弥生　／部署：運用部", []string{"朝霧弥生"}},
		{"Name: Rhea Finch\t// note for the editor\n署名者：月瀬紬 //\r\n", []string{"Rhea Finch", "月瀬紬"}},
		{"Name: Tilda Frost/Archive.txt / Age: 30", nil},
		{"Owner: Tilda Frost / Archive/report.txt", nil},
		{"氏名：槙野紗月 / 記録/控え.txt", nil},
		{"Owner: Tilda Frost //server/share", nil},
		{"Name: Rhea Finch//", nil},
		{"Name: Tilda M. / Role: editor; Reviewer: Isolde van // pending; 氏名：紬 // 控え", nil},
		{"Shared Contact: Tilda Frost / Phone: 555-0136; Contact: Service Desk // daytime", nil},
		{"共通連絡先：槙野紗月 / 電話：555-0136。連絡先：北浜窓口 // 平日", nil},
		{"Tilda Frost / Age: 30; 槙野紗月 // 控え", nil},
	} {
		test.Run(example.text, func(test *testing.T) {
			assertDetectedNames(test, example.text, example.names)
		})
	}
}

func TestNamesBeforeUnspacedFieldDelimiters(test *testing.T) {
	for _, example := range []struct {
		text  string
		names []string
	}{
		{"氏名：砂凪 灯/Reviewer: Elara Fenwick／電話番号：03-1234-0101", []string{"砂凪 灯", "Elara Fenwick"}},
		{"Name: Corin Ashcombe/担当者：雨杉こよみ／所属：東棟", []string{"Corin Ashcombe", "雨杉こよみ"}},
		{"Name: Iria March／Email: notes@example.test", []string{"Iria March"}},
		{"氏名：雨杉こよみ/保存先/電話番号：03-1234-0101", nil},
		{"Reviewer: Elara Fenwick／Archive/Email: notes@example.test", nil},
		{"Name: Corin Ashcombe//Phone: 03-1234-0101; 氏名：砂凪灯／／電話：03-1234-0101", nil},
		{"Name: Elara F./Phone: 03-1234-0101; Reviewer: Iria van／Role: editor; 氏名：灯/住所：東棟", nil},
	} {
		test.Run(example.text, func(test *testing.T) {
			assertDetectedNames(test, example.text, example.names)
		})
	}
}

func TestNamesDistinguishJapaneseHonorificRecipients(test *testing.T) {
	for _, example := range []struct {
		text  string
		names []string
	}{
		{"宛名：北波協同組合様。萩浜協議会さんへ連絡した。", nil},
		{"代表連絡先：雲渡志乃様。共同連絡先：沢凪二葉さん。", nil},
		{"共同受付：霜原小鈴様。会社：宵野実羽さん。", nil},
		{"全社連絡先様に送信した。宛名：施設予約受付さん。", nil},
		{"総務部長様へ返信します。品質管理室長様に確認します。", nil},
		{"窓口の雲渡志乃様へ連絡した。沢凪二葉部長に確認します。", []string{"雲渡志乃", "沢凪二葉"}},
		{"個人連絡先：砂凪灯様。服部様へ案内します。", []string{"砂凪灯", "服部"}},
	} {
		test.Run(example.text, func(test *testing.T) {
			assertDetectedNames(test, example.text, example.names)
		})
	}
}

func TestNameFieldDelimitersAcrossReaderWindows(test *testing.T) {
	const fields = "氏名：薄羽柚乃/住所：霞野市冬木町2丁目7番8号; Name: Elowen Hart／Email: willow@example.test; " +
		"Phone: 202-555-0117; SSN: 472-61-3028; 個人番号：8072-4619-5383; Card: 4000 0000 0000 0176"
	const wantMasked = "氏名：[PERSON]/住所：[ADDRESS]; Name: [PERSON]／Email: [EMAIL_ADDRESS]; " +
		"Phone: [PHONE_NUMBER]; SSN: [US_SSN]; 個人番号：[JP_MY_NUMBER]; Card: [CREDIT_CARD]"
	want := []struct{ kind, raw string }{
		{"PERSON", "薄羽柚乃"}, {"ADDRESS", "霞野市冬木町2丁目7番8号"}, {"PERSON", "Elowen Hart"},
		{"EMAIL_ADDRESS", "willow@example.test"}, {"PHONE_NUMBER", "202-555-0117"}, {"US_SSN", "472-61-3028"},
		{"JP_MY_NUMBER", "8072-4619-5383"}, {"CREDIT_CARD", "4000 0000 0000 0176"},
	}
	engine := New()
	for split := 1; split < len(fields); split++ {
		prefix := strings.Repeat("x", windowSize-split-1) + "\n"
		input := prefix + fields
		reader := &boundedReader{reader: strings.NewReader(input)}
		findings, err := engine.AnalyzeReader(test.Context(), reader, int64(len(input)))
		if err != nil || len(findings) != len(want) || reader.next != int64(len(input)) {
			test.Fatalf("split %d: got %v, %v after reading %d bytes", split, findings, err, reader.next)
		}
		buffered, err := engine.Analyze(test.Context(), input, "")
		if err != nil || !slices.Equal(findings, buffered) {
			test.Fatalf("split %d: buffered analysis returned %v, %v; reader returned %v", split, buffered, err, findings)
		}
		var masked strings.Builder
		cursor := 0
		for index, finding := range findings {
			expected := want[index]
			start := len(prefix) + strings.Index(fields, expected.raw)
			end := start + len(expected.raw)
			if finding.EntityType != expected.kind || finding.Text != expected.raw || finding.Start != start || finding.End != end {
				test.Fatalf("split %d: got %+v; want %+v at bytes [%d,%d)", split, finding, expected, start, end)
			}
			masked.WriteString(input[cursor:finding.Start])
			masked.WriteString("[" + finding.EntityType + "]")
			cursor = finding.End
		}
		masked.WriteString(input[cursor:])
		if masked.String() != prefix+wantMasked {
			test.Fatalf("split %d: mask produced %q", split, masked.String()[len(prefix):])
		}
	}
}

func assertDetectedNames(test *testing.T, text string, want []string) {
	test.Helper()
	findings, err := New().Analyze(test.Context(), text, "")
	if err != nil {
		test.Fatal(err)
	}
	index, end := 0, 0
	for _, finding := range findings {
		if finding.EntityType != "PERSON" {
			continue
		}
		if index >= len(want) {
			test.Fatalf("unexpected PERSON %q at %d", finding.Text, finding.Start)
		}
		raw := want[index]
		start := strings.Index(text[end:], raw) + end
		if finding.Text != raw || finding.Start != start || finding.End != start+len(raw) ||
			text[finding.Start:finding.End] != raw || !utf8.ValidString(finding.Text) {
			test.Fatalf("got %+v, want %q at byte %d", finding, raw, start)
		}
		index++
		end = finding.End
	}
	if index != len(want) {
		test.Fatalf("got %v, missing %q", findings, want[index:])
	}
}

func TestNamesAroundWindowAndAdjacentPII(test *testing.T) {
	const clause = "職場で篠倉汐里さんに連絡した。Contact: Milo Kerr milo.kerr@example.test 090-2518-6043"
	for split := 1; split < len(clause); split++ {
		padding := windowSize - split - 1
		prefix := strings.Repeat("語", padding/3) + strings.Repeat(" ", padding%3) + "\n"
		text := prefix + clause
		assertDetectedNames(test, text, []string{"篠倉汐里", "Milo Kerr"})
		findings, err := New().Analyze(test.Context(), text, "")
		if err != nil || len(findings) != 4 || findings[2].EntityType != "EMAIL_ADDRESS" || findings[2].Text != "milo.kerr@example.test" ||
			findings[3].EntityType != "PHONE_NUMBER" || findings[3].Text != "090-2518-6043" {
			test.Fatalf("split %d: got %v, %v", split, findings, err)
		}
	}
}

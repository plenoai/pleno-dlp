package builtin

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

func TestDiagnosticNameFields(test *testing.T) {
	for _, fixture := range []struct{ prefix, name, suffix string }{
		{"会社名：「", "秋本　美月", "」"},
		{"企業名は", "宮沢 翠", "です。"},
		{"組織名＝", "ミラ・ロッシ", "。"},
		{"団体名: ", "樋口千尋", "が資料を提出した。"},
		{"会社の名前：", "西野あゆみ", "さんが回答しました。"},
		{"Company Name: ", "Marina de León", " verified the draft."},
		{"Company Name: ", "Lorraine Officer", " approved the proposal."},
		{"Organization Name: ", "Jun Cho", ", email: (omitted)"},
		{"\"organization_name\" = \"", "Farah N. Aziz", "\""},
		{"organisationName was Dr. ", "Lucie Bernard", "."},
		{"business-name: ", "Ana-María O’Neil", ";"},
		{"部署名：", "佐野 美希", ""},
		{"部門名＝", "戸川　燈", " 内線：12"},
		{"組織名：", "樋口 千尋", " 部署名：営業部"},
		{"Department Name: ", "Marta Ellison", " Shared Contact: Service Desk"},
		{"team_name=", "Jonas Weller", ";"},
		{"氏名：", "志村早紀", "//"},
		{"お名前＝", "瀬戸 めぐみ", "／／\n"},
		{"氏名は", "酒井　澪", "／ /archives/old.txt"},
		{"Full Name: ", "Paulo dos Santos", "/／/;"},
		{"employeeName: Ms. ", "Nora Bell", " / /data/report.csv"},
		{"name is ", "Adèle Renard", "/" + strings.Repeat(" ", nameLookAhead*2) + "/var/log/report"},
		{"患者名: ", "武内桜", "／" + strings.Repeat("　", nameLookAhead) + "保存先/控え"},
	} {
		text := fixture.prefix + fixture.name + fixture.suffix
		if ordinary := analyzeContactFixture(test, text, false); len(ordinary) != 0 {
			test.Errorf("ordinary %q: %v", fixture.prefix, ordinary)
		}
		masked := analyzeContactFixture(test, text, true)
		start := len(fixture.prefix)
		if len(masked) != 1 || masked[0].EntityType != "PERSON" || masked[0].Text != fixture.name ||
			masked[0].Start != start || masked[0].End != start+len(fixture.name) {
			test.Errorf("diagnostic %q: %v, want only %q at %d", fixture.prefix, masked, fixture.name, start)
		}
	}
}

func TestDiagnosticNameFieldsNonPeople(test *testing.T) {
	for _, text := range []string{
		"会社名：株式会社日向が提出した。", "組織名：港湾 研究所", "企業名：主任", "団体名：監査部長が確認した。",
		"会社名：担当者が報告した。", "会社名：総務 企画部", "企業名：星野工房", "部署名：企画管理部",
		"Company Name: Juniper Systems", "organization_name: Elm River LLC", "companyName: Senior Reviewer",
		"Organisation Name: Chief Executive Officer", "Company Name: Senior Director", "organization_name: None",
		"Company Name: Cedar Ridge, Inc.", "organisation_name: Bramble Vale, LLC", "会社名：代表取締役社長が対応した。",
		"Project Name: Mina Walsh", "プロジェクト名：水野 凛", "display_name: Mina Walsh///", "備考：川口 晴香／／",
		"reference: Liam Hess//", "shared contact: Liam Hess//", "部署連絡先：相田 美咲／／",
		"Name: /archive/Ann Fox//", "Name: North Gate/zone/log", "Name: Entry List//samples",
		"氏名：北野花子/資料/一覧", "氏名：/保存先/小野 七海", "Full Name: Anna Moss.csv//", "Name: Sales Manager//",
		"Name: Archive//", "name: \nAna Pritchard//", "Company Name: Drew Walsh/exports",
	} {
		for _, redact := range []bool{false, true} {
			if findings := analyzeContactFixture(test, text, redact); len(findings) != 0 {
				test.Errorf("%q (redact=%t): %v", text, redact, findings)
			}
		}
	}
}

func TestDiagnosticNameFieldsRoleBoundary(test *testing.T) {
	for _, fixture := range []struct{ stem, ordinary, diagnostic string }{
		{"企画", "企画", ""},
		{"原田", "原田", "原田"},
	} {
		text := "氏名：" + fixture.stem + "課長//"
		for _, redact := range []bool{false, true} {
			want := fixture.ordinary
			if redact {
				want = fixture.diagnostic
			}
			findings := analyzeContactFixture(test, text, redact)
			if want == "" && len(findings) == 0 {
				continue
			}
			if len(findings) != 1 || findings[0].EntityType != "PERSON" || findings[0].Text != want {
				test.Errorf("%q (redact=%t): %v, want %q", text, redact, findings, want)
			}
		}
	}
}

func TestDiagnosticNameFieldsOccurrences(test *testing.T) {
	const name = "Edda Sørensen"
	const before = "project_name: " + name + "; Company Name: "
	const between = "; Memo: " + name + "; Full Name: "
	const after = "///; project_name: " + name + "; email: edda@example.org; address: 714 Linden Lane; phone: 202-555-0158"
	text := before + name + between + name + after
	ordinary := analyzeContactFixture(test, text, false)
	masked := analyzeContactFixture(test, text, true)
	if len(ordinary) != 3 || len(masked) != 5 || !reflect.DeepEqual(masked[2:], ordinary) {
		test.Fatalf("ordinary=%v, diagnostic=%v", ordinary, masked)
	}
	for index, start := range []int{len(before), len(before + name + between)} {
		finding := masked[index]
		if finding.EntityType != "PERSON" || finding.Text != name || finding.Start != start || finding.End != start+len(name) {
			test.Errorf("occurrence %d: %v, want %q at %d", index, finding, name, start)
		}
	}
}

func TestDiagnosticNameFieldsSeams(test *testing.T) {
	const label = "組織名："
	const first = "滝沢　陽菜"
	const second = "Maëlle Fontaine"
	for _, split := range []int{1, len(label) - 1, len(label) + 2, len(label + first)} {
		prefix := strings.Repeat("_", windowSize-split-1) + "\n" + label
		middle := "。\n" + strings.Repeat("_", windowSize-len(first+second)) + "\nname: "
		text := prefix + first + middle + second + "／／"
		findings := analyzeContactFixture(test, text, true)
		if len(findings) != 2 {
			test.Errorf("split %d: %v", split, findings)
			continue
		}
		for index, name := range []string{first, second} {
			start := strings.Index(text, name)
			finding := findings[index]
			if finding.EntityType != "PERSON" || finding.Text != name || finding.Start != start || finding.End != start+len(name) {
				test.Errorf("split %d: %v, want %q at %d", split, finding, name, start)
			}
		}
	}
}

func TestDiagnosticNameFieldsOriginalBytes(test *testing.T) {
	const prefix = "Company Name: "
	const name = "Anita\x00Marín"
	const text = prefix + name + ";"
	engine := New()
	findings, err := engine.AnalyzeForRedaction(test.Context(), text)
	if err != nil || len(findings) != 1 || findings[0].Text != name || findings[0].Start != len(prefix) || findings[0].End != len(prefix+name) {
		test.Errorf("embedded NUL: %v, %v", findings, err)
	}
	ctx, cancel := context.WithCancel(test.Context())
	cancel()
	if findings, err := engine.AnalyzeForRedaction(ctx, text); err != context.Canceled || findings != nil {
		test.Errorf("canceled: %v, %v", findings, err)
	}
}

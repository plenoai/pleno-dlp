package builtin

import (
	"bytes"
	"unicode/utf8"
)

// japaneseFieldNouns ends the labels that commonly follow a name on one line.
// Longer entries precede their own suffixes.
var japaneseFieldNouns = []string{
	"問い合わせ先", "お問い合わせ先", "問合わせ先", "問合せ先", "メールアドレス", "生年月日", "電話番号", "携帯番号", "携帯電話",
	"代表番号", "社員番号", "会員番号", "勤務先", "連絡先", "共有先", "所在地", "お名前", "担当者", "申請者", "契約者",
	"送信者", "受信者", "責任者", "承認者", "確認者", "作成者", "報告者", "記入者", "依頼者", "発言者", "署名者", "代表者",
	"管理者", "差出人", "面接官", "患者名", "会社名", "企業名", "組織名", "団体名", "部署名", "部門名", "チーム名", "チーム",
	"氏名", "名前", "宛名", "担当", "住所", "電話", "携帯", "内線", "メール", "年齢", "性別", "役職", "役割", "権限", "備考",
	"部署", "部門", "所属", "会社", "窓口", "受付",
}

var japaneseFieldModifiers = []string{
	"共通", "共有", "共同", "代表", "総合", "全社", "法人", "組織", "部署", "部門", "会社", "個人", "緊急", "自宅", "社用", "社内",
}

// nameBeforeNextField returns the length of the part of a name field value that
// precedes an adjacent field label, such as "shared contact:" or 共有先：.
// It returns 0 when the value holds no such label.
func nameBeforeNextField(value []byte) int {
	for pos := 0; pos < len(value); {
		char, width := utf8.DecodeRune(value[pos:])
		switch char {
		case ':', '：', '=', '＝':
			key := bytes.TrimRight(value[:pos], nameFieldEnd)
			start := japaneseFieldLabelStart(key)
			if start == len(key) {
				start = latinFieldLabelStart(key)
			}
			if start == len(key) {
				return fullJapaneseNameBeforeKey(key)
			}
			return len(bytes.TrimRight(key[:start], nameFieldEnd))
		case '\r', '\n', ',', '，', '、', ';', '；', '。', '|', '/', '／', '!', '！', '?', '？', '@':
			return 0
		}
		pos += width
	}
	return 0
}

// fullJapaneseNameBeforeKey accepts an unknown one-word label after a name of
// three or more characters. A shorter first word may be only the surname.
func fullJapaneseNameBeforeKey(key []byte) int {
	first := japaneseWordLength(key)
	rest := trimNameSpace(key[first:])
	if utf8.RuneCount(key[:first]) < 3 || len(rest) == 0 || len(rest) == len(key)-first || japaneseWordLength(rest) != len(rest) {
		return 0
	}
	return first
}

func japaneseFieldLabelStart(key []byte) int {
	head := key
	if last, _ := utf8.DecodeLastRune(key); japaneseNameScript(last) == 0 {
		return len(key)
	}
	for _, noun := range japaneseFieldNouns {
		if rest, found := bytes.CutSuffix(head, []byte(noun)); found {
			head = rest
			break
		}
	}
	if len(head) == len(key) {
		return len(key)
	}
	for trimmed := true; trimmed; {
		trimmed = false
		for _, modifier := range japaneseFieldModifiers {
			if rest, found := bytes.CutSuffix(head, []byte(modifier)); found {
				head, trimmed = rest, true
				break
			}
		}
	}
	return len(head)
}

func latinFieldLabelStart(key []byte) int {
	noun, head := latinLabelWord(key)
	if string(noun.bytes()) == "number" {
		noun, head = latinLabelWord(head)
	}
	switch string(noun.bytes()) {
	case "":
		return len(key)
	case "email", "mail", "phone", "telephone", "mobile", "fax", "address", "age", "dob", "title", "role", "extension":
	default:
		if nameFieldContext(noun.bytes()) == nameUnmarked {
			return len(key)
		}
	}
	for count := 0; count < 3; count++ {
		word, rest := latinLabelWord(head)
		if word.size == 0 || latinNameParticle(word.bytes()) {
			break
		}
		if first := head[len(rest)]; first >= 'A' && first <= 'Z' && !latinFieldModifier(word.bytes()) {
			break
		}
		head = rest
	}
	return len(head)
}

func latinFieldModifier(word []byte) bool {
	switch string(word) {
	case "shared", "team", "group", "department", "company", "organization", "organisation", "business", "vendor", "supplier",
		"service", "technical", "support", "billing", "general", "office", "home", "work", "main", "mobile", "cell",
		"display", "file", "project", "product", "user", "login", "account", "contact", "customer", "employee", "emergency",
		"full", "first", "last", "middle", "given", "family", "legal", "preferred", "job", "email", "mailing", "phone":
		return true
	}
	return false
}

// nameInFieldValue rescans a name field value that the grammar rejected because
// a field label follows the name without a delimiter, or because a department
// stands beside it (総務部 佐藤太郎, 佐藤太郎 総務部).
func (scan *nameScanner) nameInFieldValue(text []byte, pos int, left []byte, before rune, script nameScript) int {
	switch before {
	case ':', '：', '=', '＝', 'は', ' ', '\t', '　', '\u00a0', '\'', '"', '“', '‘', '「', '『':
	default:
		return 0
	}
	value := text[pos:min(len(text), pos+nameLookAhead)]
	end := nameBeforeNextField(value)
	afterUnit := false
	if script != 0 {
		var head []byte
		if head, afterUnit = trimJapaneseUnit(left); afterUnit {
			left = head
			before, _ = utf8.DecodeLastRune(left)
		}
		if name := nameBeforeJapaneseUnit(value); name != 0 && (end == 0 || name < end) {
			end = name
		}
	}
	if end == 0 && !afterUnit || nameContextBefore(left, before) != nameField {
		return 0
	}
	if script != 0 {
		if end != 0 {
			text = text[:pos+end]
		}
		return scan.japaneseNameAt(text, pos, left, before, nameField)
	}
	// One capitalized word before a label is more often part of the label.
	if name := value[:end]; bytes.ContainsAny(name, nameSpace) {
		return latinNameAt(name, nameField)
	}
	return 0
}

// trimJapaneseUnit removes a department that ends left, as in 氏名：総務部 .
func trimJapaneseUnit(left []byte) ([]byte, bool) {
	unitEnd := len(bytes.TrimRight(left, nameSpace))
	if unitEnd == len(left) {
		return left, false
	}
	unit := unitEnd
	for unit > 0 {
		char, width := utf8.DecodeLastRune(left[:unit])
		if japaneseNameScript(char) == 0 {
			break
		}
		unit -= width
	}
	return left[:unit], unit < unitEnd && japaneseOrganizationName(left[unit:unitEnd])
}

// nameBeforeJapaneseUnit returns the length of the one or two words of value
// that precede a department.
func nameBeforeJapaneseUnit(value []byte) int {
	end := 0
	for range 3 {
		rest := trimNameSpace(value[end:])
		start := len(value) - len(rest)
		word := rest[:japaneseWordLength(rest)]
		if len(word) == 0 || end != 0 && start == end {
			return 0
		}
		if japaneseOrganizationName(word) {
			return end
		}
		end = start + len(word)
	}
	return 0
}

func japaneseWordLength(text []byte) int {
	for pos := 0; pos < len(text); {
		char, width := utf8.DecodeRune(text[pos:])
		if japaneseNameScript(char) == 0 {
			return pos
		}
		pos += width
	}
	return len(text)
}

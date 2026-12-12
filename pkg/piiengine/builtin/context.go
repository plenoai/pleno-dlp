package builtin

import (
	"bytes"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"
)

const fieldPadding = " \t　\"'「」“”"

func fieldLabel(text []byte, pos int) []byte {
	label := bytes.TrimRight(text[max(0, pos-96):pos], fieldPadding+"：:=#")
	return bytes.TrimSuffix(label, []byte("は"))
}

func hasLabel(label []byte, choices ...string) bool {
	for _, choice := range choices {
		start := len(label) - len(choice)
		if start < 0 || !bytes.EqualFold(label[start:], []byte(choice)) {
			continue
		}
		if start == 0 || choice[0] >= utf8.RuneSelf || !asciiAlnum(label[start-1]) && label[start-1] != '_' {
			return true
		}
	}
	return false
}

var contextShapes = sync.OnceValue(func() map[string]*regexp.Regexp {
	const nameWord = `[A-Z][a-zA-Z]{0,30}(?:['’-][a-zA-Z]{1,24})?`
	const street = `(?i)^[0-9]{1,7}[a-z]? +(?:[a-z0-9'’.-]{1,32} +){1,6}(?:street|st|avenue|ave|road|rd|boulevard|blvd|drive|dr|lane|ln|way|court|ct|parkway|pkwy|place|pl|terrace|ter|circle|cir|highway|hwy|square|sq)\b\.?`
	const unit = `(?: +(?:NE|NW|SE|SW|N|S|E|W)\b)?(?:,? +(?:apt\.?|unit|suite|ste\.?|#) *[a-z0-9-]{1,12})?`
	const city = `(?:, +[a-z.'-]{2,30}(?: +[a-z.'-]{1,24}){0,3},? +[a-z]{2}\b(?: +[0-9]{5}(?:-[0-9]{4})?)?)?`
	const postalCode = `(?:〒?[ 　]*[0-9０-９]{3}[-－‐−ー]?[0-9０-９]{4}[ 　]*)?`
	const location = `[\p{Han}ぁ-んァ-ヶ々ー]{1,24}[市区郡町村][\p{Han}ぁ-んァ-ヶ々ー]{0,36}`
	const block = `[0-9０-９]{1,5}(?:(?:丁目|番地?の?|[-－‐−ー])[0-9０-９]{1,5}){0,3}(?:丁目|番地?|号)?`
	return map[string]*regexp.Regexp{
		"englishName":     regexp.MustCompile(`^` + nameWord + `(?: +(?:[A-Z]\. |` + nameWord + ` +)?` + nameWord + `)?`),
		"japaneseName":    regexp.MustCompile(`^(?:[\p{Han}々]{1,5}[ 　]+[\p{Han}々ぁ-んァ-ヶー]{1,8}|[\p{Han}々]{1,8}[ぁ-んァ-ヶー]{0,6}|[ァ-ヶー]{2,8}[・ 　][ァ-ヶー]{2,8})`),
		"englishAddress":  regexp.MustCompile(street + unit + city),
		"japaneseAddress": regexp.MustCompile(`^` + postalCode + location + block),
	}
})

func contextAt(text []byte, pos int, char rune, width int) (string, int, int) {
	if char == ' ' && (pos == 0 || text[pos-1] < utf8.RuneSelf && (pos < 3 || text[pos-3] != ' ')) {
		return "", 0, 0
	}
	label := fieldLabel(text, pos)
	var name, address bool
	if char == ' ' {
		name = hasLabel(label, "my name is", "his name is", "her name is", "i am", "氏名", "お名前", "担当者")
		address = hasLabel(label, "live at", "lives at", "address is", "住所", "所在地")
	} else {
		name = hasLabel(label, "name", "full_name", "customer_name", "patient_name", "contact", "patient", "customer", "氏名", "名前", "担当者", "連絡先", "宛名", "申請者", "患者名", "契約者") &&
			!hasLabel(label, "file name", "project name", "company name", "product name", "user name", "service name", "branch name")
		address = char == '〒' || hasLabel(label, "address", "home_address", "mailing_address", "street_address", "住所", "所在地", "送付先", "居住地")
	}
	if !name && !address {
		return "", 0, 0
	}
	start := pos + width
	if char == '〒' {
		start = pos
	}
	field := string(text[start:min(start+512, len(text))])
	value := strings.TrimLeft(field, fieldPadding)
	start += len(field) - len(value)
	if len(value) == 0 {
		return "", 0, 0
	}
	shapes := contextShapes()
	if address {
		match := shapes["japaneseAddress"].FindString(value)
		if match == "" {
			match = shapes["englishAddress"].FindString(value)
		}
		if match != "" {
			return "ADDRESS", start, start + len(match)
		}
		return "", 0, 0
	}
	match := shapes["englishName"].FindString(value)
	if match != "" {
		match = trimNextLabel(value, match)
		if len(match) < 2 || !strings.Contains(match, " ") && len(match) > 3 && !hasLabel(label, "my name is", "first name", "given name") {
			return "", 0, 0
		}
		for word := range strings.FieldsSeq(match) {
			switch strings.ToLower(word) {
			case "api", "id", "url", "new", "test", "user", "unknown", "server", "project", "build", "system", "company", "account", "support", "team", "inc", "llc", "corp", "not", "none", "null", "service", "release", "example", "default", "file", "app", "developer", "open", "source", "address", "email", "phone":
				return "", 0, 0
			}
		}
	} else {
		match = trimNextLabel(value, shapes["japaneseName"].FindString(value))
		for _, suffix := range []string{"さん", "様", "です", "と申します", "が", "は"} {
			if index := strings.Index(match, suffix); index > 0 {
				match = match[:index]
			}
		}
		if utf8.RuneCountInString(match) < 2 || strings.Contains(match, "会社") || strings.Contains(match, "入力") {
			return "", 0, 0
		}
		switch match {
		case "未設定", "該当なし", "不明", "匿名", "利用者", "担当者", "氏名", "電話番号", "削除済み", "登録済み", "未登録", "住所", "管理者", "空欄", "記入例":
			return "", 0, 0
		}
	}
	if len(match) < len(value) {
		next := value[len(match)]
		if next == '@' || next == '_' || asciiAlnum(next) {
			return "", 0, 0
		}
	}
	return "PERSON", start, start + len(match)
}

func trimNextLabel(value, match string) string {
	if rest := value[len(match):]; strings.HasPrefix(rest, ":") || strings.HasPrefix(rest, "：") || strings.HasPrefix(rest, "=") {
		if split := strings.LastIndexAny(match, " 　"); split > 0 {
			return strings.TrimRight(match[:split], " 　")
		}
	}
	return match
}

package builtin

import (
	"bytes"
	"regexp"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

var numberShapes = sync.OnceValue(func() map[string]*regexp.Regexp {
	const japanNumber = `(?:[5-9]0[ -]?\d{4}[ -]?\d{4}|[1-9]\d{0,3}(?:[ -]?\d{1,4}[ -]?|\(\d{1,4}\))\d{4}|(?:120|570)[ -]?\d{3}[ -]?\d{3})`
	const japanArea = `(?:[1-9]\d{0,3}\)[ -]?\d{1,4}[ -]?\d{4}|(?:120|570)\)[ -]?\d{3}[ -]?\d{3})`
	return map[string]*regexp.Regexp{
		"US_SSN":                 regexp.MustCompile(`^(?:\d{3}-\d{2}-\d{4}|\d{3} \d{2} \d{4}|\d{9})$`),
		"JP_MY_NUMBER":           regexp.MustCompile(`^\d{4}[- ]?\d{4}[- ]?\d{4}$`),
		"CREDIT_CARD":            regexp.MustCompile(`^(?:\d{13,19}|\d{4}[- ]\d{6}[- ]\d{4,5}|\d{4}(?:[- ]\d{4}){2}[- ]\d{1,4}(?:[- ]\d{3})?)$`),
		"US_PHONE":               regexp.MustCompile(`^(?:(?:\+?1|00[ .-]?1|010[ .-]?1)[ .-]?)?(?:\([2-9]\d\d\)|[2-9]\d\d)[ .-]?[2-9]\d\d[ .-]?\d{4}$`),
		"JP_PHONE":               regexp.MustCompile(`^(?:0` + japanNumber + `|\(0` + japanArea + `)$`),
		"JP_INTERNATIONAL_PHONE": regexp.MustCompile(`^(?:\+81|00[ -]?81|011[ -]?81)[ -]?(?:(?:(?:\(0\)|0)[ -]?)?(?:` + japanNumber + `|\(` + japanArea + `)|\(0` + japanArea + `)$`),
	}
})

func isNumberStart(char rune) bool {
	return char >= '0' && char <= '9' || char >= '０' && char <= '９' || char == '+' || char == '＋' || char == '(' || char == '（'
}

func numberChar(char rune) byte {
	switch char {
	case '‐', '‑', '−', 'ー', '－', '–':
		return '-'
	case '　', '\u00a0', '\u202f':
		return ' '
	case '+', '(', ')', ' ', '.', '-':
		return byte(char)
	case '＋', '（', '）', '．':
		return byte(char - '！' + '!')
	}
	if char >= '０' && char <= '９' {
		return byte(char - '０' + '0')
	}
	if char >= '0' && char <= '9' {
		return byte(char)
	}
	return 0
}

func numericNeighbor(char rune) bool {
	return char == '+' || char == '＋' || char == '_' || char == '＿' || char == '@' || char == '＠' ||
		char < utf8.RuneSelf && asciiAlnum(byte(char)) || char >= '０' && char <= '９' ||
		char >= 'Ａ' && char <= 'Ｚ' || char >= 'ａ' && char <= 'ｚ'
}

func numberAt(text []byte, start int, redact bool) (string, int, float64) {
	before, width := utf8.DecodeLastRune(text[:start])
	if numericNeighbor(before) {
		return "", 0, 0
	}
	if numberChar(before) == '-' || numberChar(before) == '.' {
		previous, _ := utf8.DecodeLastRune(text[:start-width])
		if numericNeighbor(previous) {
			return "", 0, 0
		}
	}
	var shape [40]byte
	var digits [19]byte
	var kind string
	var score float64
	var end, count int
	var label, phoneContext []byte
	labelRead := false
	for index, pos := 0, start; index < len(shape) && pos < len(text); index++ {
		char, width := utf8.DecodeRune(text[pos:])
		value := numberChar(char)
		if value == 0 || value == '+' && index != 0 || value == ' ' && index > 0 && shape[index-1] == ' ' {
			break
		}
		pos += width
		shape[index] = value
		if value < '0' || value > '9' {
			continue
		}
		if count == len(digits) {
			break
		}
		digits[count] = value
		count++
		if count < 9 {
			continue
		}
		next, nextWidth := utf8.DecodeRune(text[pos:])
		attachedExtension := next == 'x' || next == 'X' || next == 'e' || next == 'E'
		if numericNeighbor(next) && !attachedExtension {
			continue
		}
		after, _ := utf8.DecodeRune(text[pos+nextWidth:])
		nextValue := numberChar(next)
		if (nextValue == '-' || nextValue == '.') && isNumberStart(after) {
			continue
		}
		if attachedExtension && !phoneExtension(text[pos:]) {
			continue
		}
		if !labelRead {
			label = fieldLabel(text, start)
			phoneContext = numberLabel(text, start)
			labelRead = true
		}
		candidate, confidence := classifyNumber(string(shape[:index+1]), string(digits[:count]), label, phoneContext, redact)
		if candidate == "" || attachedExtension && candidate != "PHONE_NUMBER" {
			continue
		}
		if nextValue == '(' && isNumberStart(after) && numberChar(after) != '(' &&
			!numberParentheticalNote(text[pos+nextWidth:]) {
			continue
		}
		if candidate == "PHONE_NUMBER" && (numberInEmail(text, start, pos) || precedingPhonePrefix(text, start)) {
			continue
		}
		if candidate == "JP_MY_NUMBER" && nextValue == ' ' && isNumberStart(after) && !myNumberLabel(label) {
			continue
		}
		kind, end, score = candidate, pos, confidence
	}
	return kind, end, score
}

func numberParentheticalNote(text []byte) bool {
	depth := 1
	latinLetters := 0
	var prose bool
	for _, char := range string(text[:min(len(text), 512)]) {
		if unicode.IsLetter(char) && unicode.Is(unicode.Latin, char) {
			latinLetters++
			continue
		}
		if latinLetters >= 2 && !numericNeighbor(char) && !unicode.IsNumber(char) {
			prose = true
		}
		latinLetters = 0
		switch char {
		case ')', '）':
			depth--
			if depth == 0 {
				return prose
			}
		case '(', '（':
			depth++
		case '\r', '\n':
			return false
		default:
			prose = prose || unicode.In(char, unicode.Han, unicode.Hiragana, unicode.Katakana)
		}
	}
	return false
}

func phoneExtension(text []byte) bool {
	width := 1
	if len(text) >= 3 && bytes.EqualFold(text[:3], []byte("ext")) {
		width = 3
		if width < len(text) && text[width] == '.' {
			width++
		}
	} else if text[0] != 'x' && text[0] != 'X' {
		return false
	}
	end := width
	for end < len(text) && end-width < 6 && text[end] >= '0' && text[end] <= '9' {
		end++
	}
	next, _ := utf8.DecodeRune(text[end:])
	return end > width && !numericNeighbor(next)
}

func numberLabel(text []byte, start int) []byte {
	prefix := text[max(0, start-96):start]
	trimmed := bytes.TrimRight(prefix, fieldPadding+"\u00a0\u202f：:=#([{（［｛【〈《『‘«")
	label := bytes.TrimRight(fieldLabel(text, start-len(prefix)+len(trimmed)), fieldPadding)
	if len(label) >= 3 && bytes.EqualFold(label[len(label)-3:], []byte(" is")) {
		label = label[:len(label)-3]
	}
	return label
}

func precedingPhonePrefix(text []byte, start int) bool {
	const separators = " \t　\u00a0\u202f-‐‑−ー－–(（"
	floor := max(0, start-32)
	trimmed := bytes.TrimRight(text[floor:start], separators)
	if len(trimmed) == start-floor {
		return false
	}
	end := floor + len(trimmed)
	pos, group := previousDialGroup(text, end)
	if group == "" {
		return false
	}
	before, _ := utf8.DecodeLastRune(text[:pos])
	if (before == '+' || before == '＋') && len(group) <= 3 && group[0] != '0' {
		return true
	}
	switch group {
	case "1", "00", "010", "011", "001", "0081", "0101", "01181":
		if nonContactNumberLabel(numberLabel(text, pos)) {
			return true
		}
	}
	if pos >= floor && (group == "1" || group == "81") {
		trimmed = bytes.TrimRight(text[floor:pos], separators)
		if len(trimmed) < pos-floor {
			access, code := previousDialGroup(text, floor+len(trimmed))
			if code == "00" || code == "010" && group == "1" || code == "011" && group == "81" {
				return nonContactNumberLabel(numberLabel(text, access))
			}
		}
	}
	return false
}

func previousDialGroup(text []byte, end int) (int, string) {
	var digits [6]byte
	pos, start := end, len(digits)
	for pos > 0 && start > 0 {
		char, width := utf8.DecodeLastRune(text[:pos])
		digit := numberChar(char)
		if digit < '0' || digit > '9' {
			break
		}
		start--
		digits[start] = digit
		pos -= width
	}
	return pos, string(digits[start:])
}

func identifierLabel(label []byte) bool {
	return hasLabel(label, "id", "order", "order_id", "user_id", "account_id", "build_id", "order number", "sku", "invoice", "invoice number", "timestamp", "version", "注文番号", "伝票番号", "商品番号")
}

func nonContactNumberLabel(label []byte) bool {
	return identifierLabel(label) || hasLabel(label, "orderId", "userId", "accountId", "buildId", "tracking number", "serial number", "追跡番号", "会員番号", "顧客番号")
}

func myNumberLabel(label []byte) bool {
	return hasLabel(label, "個人番号", "マイナンバー", "my number", "mynumber", "my_number", "jp_my_number")
}

func classifyNumber(shape, digits string, label, phoneContext []byte, redact bool) (string, float64) {
	if strings.Count(digits, digits[:1]) == len(digits) {
		return "", 0
	}
	identifier := identifierLabel(label)
	if identifier && !redact {
		return "", 0
	}
	shapes := numberShapes()
	switch len(digits) {
	case 9:
		if shapes["US_SSN"].MatchString(shape) && (strings.Contains(shape, "-") || hasLabel(label, "ssn", "us_ssn", "social security number", "社会保障番号")) &&
			digits[:3] != "000" && digits[:3] != "666" && digits[0] != '9' && digits[3:5] != "00" && digits[5:] != "0000" {
			return "US_SSN", 0.9
		}
	case 12:
		if shapes["JP_MY_NUMBER"].MatchString(shape) && (myNumberLabel(label) || len(shape) == 14) && validMyNumber(digits) {
			return "JP_MY_NUMBER", 0.99
		}
	case 13, 14, 15, 16, 17, 18, 19:
		if shapes["CREDIT_CARD"].MatchString(shape) && validCard(digits) {
			return "CREDIT_CARD", 0.99
		}
	}
	if identifier || len(digits) < 10 || len(digits) > 16 || nonContactNumberLabel(phoneContext) || myNumberLabel(phoneContext) || hasLabel(phoneContext, "ssn", "credit card", "カード番号") {
		return "", 0
	}
	phoneLabel := hasLabel(phoneContext, "tel", "phone", "telephone", "phone number", "phone_number", "mobile", "fax", "fax number", "call", "call me at", "call us at", "reach me at", "reach us at", "電話", "電話番号", "携帯", "携帯番号", "連絡先")
	if (len(shape) != len(digits) || len(digits) > 11 || phoneLabel) && shapes["US_PHONE"].MatchString(shape) {
		national := digits[len(digits)-10:]
		if national[1:3] != "11" && national[4:6] != "11" {
			return "PHONE_NUMBER", 0.9
		}
	}
	if shapes["JP_PHONE"].MatchString(shape) && japanesePhoneLength(digits[1:], phoneLabel || len(shape) != len(digits)) {
		return "PHONE_NUMBER", 0.9
	}
	if shapes["JP_INTERNATIONAL_PHONE"].MatchString(shape) {
		dialCodeLength := 2
		switch {
		case strings.HasPrefix(digits, "00"):
			dialCodeLength = 4
		case strings.HasPrefix(digits, "011"):
			dialCodeLength = 5
		}
		if japanesePhoneLength(strings.TrimPrefix(digits[dialCodeLength:], "0"), true) {
			return "PHONE_NUMBER", 0.9
		}
	}
	return "", 0
}

func japanesePhoneLength(national string, formatted bool) bool {
	if strings.HasPrefix(national, "120") || strings.HasPrefix(national, "570") {
		return len(national) == 9
	}
	mobile := national[0] >= '5' && national[1] == '0'
	return mobile && len(national) == 10 || !mobile && len(national) == 9 && formatted
}

func validMyNumber(digits string) bool {
	sum := 0
	for pos := 0; pos < 11; pos++ {
		sum += int(digits[10-pos]-'0') * (pos%6 + 2)
	}
	remainder := sum % 11
	check := 0
	if remainder > 1 {
		check = 11 - remainder
	}
	return int(digits[11]-'0') == check
}

func validCard(digits string) bool {
	length := len(digits)
	switch {
	case digits[0] == '4' && (length == 13 || length == 16 || length == 19):
	case length == 16 && (digits[:2] >= "51" && digits[:2] <= "55" || digits[:4] >= "2221" && digits[:4] <= "2720"):
	case length == 15 && (digits[:2] == "34" || digits[:2] == "37"):
	case length == 14 && (digits[:3] >= "300" && digits[:3] <= "305" || digits[:2] == "36" || digits[:2] == "38" || digits[:2] == "39"):
	case length >= 16 && (digits[:4] >= "3528" && digits[:4] <= "3589" || digits[:4] == "6011" || digits[:2] == "62" || digits[:3] >= "644" && digits[:3] <= "649" || digits[:2] == "65"):
	default:
		return false
	}
	sum := 0
	for pos := range digits {
		value := int(digits[pos] - '0')
		if (length-pos)%2 == 0 {
			value *= 2
			if value > 9 {
				value -= 9
			}
		}
		sum += value
	}
	return sum%10 == 0
}

package builtin

import (
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"
)

var numberShapes = sync.OnceValue(func() map[string]*regexp.Regexp {
	return map[string]*regexp.Regexp{
		"US_SSN":       regexp.MustCompile(`^(?:\d{3}-\d{2}-\d{4}|\d{3} \d{2} \d{4}|\d{9})$`),
		"JP_MY_NUMBER": regexp.MustCompile(`^\d{4}[- ]?\d{4}[- ]?\d{4}$`),
		"CREDIT_CARD":  regexp.MustCompile(`^(?:\d{13,19}|\d{4}[- ]\d{6}[- ]\d{4,5}|\d{4}(?:[- ]\d{4}){2}[- ]\d{1,4}(?:[- ]\d{3})?)$`),
		"US_PHONE":     regexp.MustCompile(`^(?:\+?1[ .-]?)?(?:\([2-9]\d\d\)|[2-9]\d\d)[ .-]?[2-9]\d\d[ .-]?\d{4}$`),
		"JP_PHONE":     regexp.MustCompile(`^(?:(?:0|\+81[ -]?(?:\(0\)[ -]?)?)(?:[5-9]0[ -]?\d{4}[ -]?\d{4}|[1-9]\d{0,3}(?:[ -]?\d{1,4}[ -]?|\(\d{1,4}\))\d{4})|\(0[1-9]\d{0,3}\) ?\d{1,4}[ -]?\d{4})$`),
	}
})

func isNumberStart(char rune) bool {
	return char >= '0' && char <= '9' || char >= '０' && char <= '９' || char == '+' || char == '＋' || char == '(' || char == '（'
}

func numberChar(char rune) byte {
	switch char {
	case '‐', '‑', '−', 'ー', '－', '–':
		return '-'
	case '　', '\u00a0':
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
	return isNumberStart(char) || char == '_' || char == '@' || char < utf8.RuneSelf && asciiAlnum(byte(char))
}

func numberAt(text []byte, start int) (string, int, float64) {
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
		if numericNeighbor(next) {
			continue
		}
		after, _ := utf8.DecodeRune(text[pos+nextWidth:])
		if (numberChar(next) == '-' || numberChar(next) == '.') && isNumberStart(after) {
			continue
		}
		label := fieldLabel(text, start)
		candidate, confidence := classifyNumber(string(shape[:index+1]), string(digits[:count]), label)
		if candidate != "" && !(candidate == "JP_MY_NUMBER" && numberChar(next) == ' ' && isNumberStart(after) && !myNumberLabel(label)) {
			kind, end, score = candidate, pos, confidence
		}
	}
	return kind, end, score
}

func myNumberLabel(label []byte) bool {
	return hasLabel(label, "個人番号", "マイナンバー", "my number", "mynumber", "my_number", "jp_my_number")
}

func classifyNumber(shape, digits string, label []byte) (string, float64) {
	if strings.Count(digits, digits[:1]) == len(digits) || hasLabel(label, "id", "order", "order_id", "user_id", "account_id", "build_id", "order number", "sku", "invoice", "invoice number", "timestamp", "version", "注文番号", "伝票番号", "商品番号") {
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
	if len(digits) < 10 || len(digits) > 13 || myNumberLabel(label) || hasLabel(label, "ssn", "credit card", "カード番号") {
		return "", 0
	}
	phoneLabel := hasLabel(label, "tel", "phone", "telephone", "phone number", "phone_number", "mobile", "fax", "call", "電話", "電話番号", "携帯", "携帯番号", "連絡先")
	if (len(shape) != len(digits) || phoneLabel) && shapes["US_PHONE"].MatchString(shape) {
		national := digits[len(digits)-10:]
		if national[1:3] != "11" && national[4:6] != "11" {
			return "PHONE_NUMBER", 0.9
		}
	}
	if shapes["JP_PHONE"].MatchString(shape) {
		national := digits[1:]
		if strings.HasPrefix(shape, "+81") {
			national = strings.TrimPrefix(digits[2:], "0")
		}
		mobile := national[0] >= '5' && national[1] == '0'
		if mobile && len(national) == 10 || !mobile && len(national) == 9 && (phoneLabel || len(shape) != len(digits)) {
			return "PHONE_NUMBER", 0.9
		}
	}
	return "", 0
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

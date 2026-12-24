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

// endsLikeAddressLabel cheaply rejects text that no address label can end.
func endsLikeAddressLabel(label []byte) bool {
	if len(label) == 0 {
		return false
	}
	switch label[len(label)-1] {
	case 't', 'T', 's', 'S':
		return true
	}
	return label[len(label)-1] >= utf8.RuneSelf && bytesHaveSuffix(label, "所", "地", "先")
}

var contextShapes = sync.OnceValue(func() map[string]*regexp.Regexp {
	const street = `(?i)^[0-9]{1,7}[a-z]? +(?:[a-z0-9'’.-]{1,32} +){1,6}(?:street|st|avenue|ave|road|rd|boulevard|blvd|drive|dr|lane|ln|way|court|ct|parkway|pkwy|place|pl|terrace|ter|circle|cir|highway|hwy|square|sq)\b\.?`
	const unit = `(?: +(?:NE|NW|SE|SW|N|S|E|W)\b)?(?:,? +(?:apt\.?|unit|suite|ste\.?|#) *[a-z0-9-]{1,12})?`
	const city = `(?:, +[a-z.'-]{2,30}(?: +[a-z.'-]{1,24}){0,3},? +[a-z]{2}\b(?: +[0-9]{5}(?:-[0-9]{4})?)?)?`
	// A locality on the next line needs a comma, a state code and a ZIP code,
	// so that an unrelated following line stays outside the address.
	const nextLine = `(?:(?:, +[a-z0-9 #.-]{1,24})?,?[ \t]*\r?\n[ \t]*[a-z.'-]{2,30}(?: +[a-z.'-]{1,24}){0,3}, +` +
		`(?-i:A[KLRZ]|C[AOT]|D[CE]|FL|GA|HI|I[ADLN]|K[SY]|LA|M[ADEINOST]|N[CDEHJMVY]|O[HKR]|P[AR]|RI|S[CD]|T[NX]|UT|V[AT]|W[AIVY])` +
		` +[0-9]{5}(?:-[0-9]{4})?\b)`
	const postalCode = `(?:〒?[ 　]*[0-9０-９]{3}[-－‐−ー]?[0-9０-９]{4}[ 　]*)?`
	const location = `[\p{Han}ぁ-んァ-ヶ々ー]{1,24}[市区郡町村][\p{Han}ぁ-んァ-ヶ々ー]{0,36}`
	const block = `[0-9０-９]{1,5}(?:(?:丁目|番地?の?|[-－‐−ー])[0-9０-９]{1,5}){0,3}(?:丁目|番地?|号)?`
	// A lot number after a space must have the shape of one: 港北区 3回 is not.
	const spacedBlock = `[ 　]{1,3}[0-9０-９]{1,5}(?:(?:丁目|番地?の?|[-－‐−ー])[0-9０-９]{1,5}){1,3}(?:丁目|番地?|号)?`
	return map[string]*regexp.Regexp{
		"englishAddress":  regexp.MustCompile(street + unit + `(?:` + nextLine + `|` + city + `)`),
		"japaneseAddress": regexp.MustCompile(`^` + postalCode + location + `(?:` + block + `|` + spacedBlock + `)`),
	}
})

func contextAt(text []byte, pos int, char rune, width int) (string, int, int) {
	if char == ' ' && (pos == 0 || text[pos-1] < utf8.RuneSelf && (pos < 3 || text[pos-3] != ' ')) {
		return "", 0, 0
	}
	label := fieldLabel(text, pos)
	if char != '〒' && !endsLikeAddressLabel(label) {
		return "", 0, 0
	}
	var address bool
	if char == ' ' {
		address = hasLabel(label, "live at", "lives at", "address is", "住所", "所在地")
	} else {
		address = char == '〒' || hasLabel(label, "address", "home_address", "mailing_address", "street_address", "住所", "所在地", "送付先", "居住地")
	}
	if !address {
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
	match := shapes["japaneseAddress"].FindString(value)
	if match == "" {
		match = shapes["englishAddress"].FindString(value)
	}
	if match != "" {
		return "ADDRESS", start, start + len(match)
	}
	return "", 0, 0
}

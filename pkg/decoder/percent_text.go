package decoder

import (
	"unicode"
	"unicode/utf8"
)

type percentText struct {
	pending [utf8.UTFMax]byte
	used    int
	invalid bool
}

func readablePercent(data []byte) bool {
	var text percentText
	bad := text.scan(data)
	return printableCounts(int64(len(data)), bad) || len(data) > 0 && text.complete()
}

func (text *percentText) complete() bool {
	return !text.invalid && text.used == 0
}

func (text *percentText) scan(data []byte) int64 {
	if text.invalid {
		return countNonPrintable(data)
	}
	var bad int64
	for index, value := range data {
		asciiText := value >= 0x20 && value <= 0x7e || value == '\t' || value == '\n' || value == '\r'
		if !asciiText {
			bad++
		} else if text.used == 0 {
			continue
		}
		text.pending[text.used] = value
		text.used++
		pending := text.pending[:text.used]
		if !utf8.FullRune(pending) {
			continue
		}
		character, width := utf8.DecodeRune(pending)
		text.used = 0
		if character == utf8.RuneError && width == 1 || !unicode.IsGraphic(character) {
			text.invalid = true
			return bad + countNonPrintable(data[index+1:])
		}
	}
	return bad
}

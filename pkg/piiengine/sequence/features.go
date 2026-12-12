package sequence

import "unicode"

const (
	shapeRows   = 1 << 13
	featureRows = 1 << 17
	padding     = 3
)

const (
	leftEdge uint32 = iota + 1
	rightEdge
	space
	lineBreak
	punctuation
	other
	digit
	han
	hiragana
	katakana
	letter
	lower
	upper
)

type symbol struct {
	char, shape       uint32
	word, form, place uint32
	before, after     uint32
}

func classify(char rune) symbol {
	item := symbol{char: uint32(char), shape: other}
	switch {
	case char == '\n' || char == '\r':
		item.shape = lineBreak
	case unicode.IsSpace(char):
		item.shape = space
	case unicode.IsDigit(char):
		item.shape, item.char = digit, '0'
	case unicode.IsUpper(char):
		item.shape, item.char = upper, uint32(unicode.ToLower(char))
	case unicode.IsLower(char):
		item.shape = lower
	case unicode.Is(unicode.Han, char):
		item.shape = han
	case unicode.Is(unicode.Hiragana, char):
		item.shape = hiragana
	case unicode.Is(unicode.Katakana, char):
		item.shape = katakana
	case unicode.IsLetter(char):
		item.shape = letter
	case unicode.IsPunct(char):
		item.shape = punctuation
	}
	return item
}

func combine(first, second uint32) uint32 {
	return first*16777619 ^ second
}

func symbolize(dst []symbol, text string) []symbol {
	start := symbol{char: unicode.MaxRune + 1, shape: leftEdge}
	end := symbol{char: unicode.MaxRune + 2, shape: rightEdge}
	items := append(dst[:0], start, start, start)
	for _, char := range text {
		items = append(items, classify(char))
	}
	previous := start.char
	for first := padding; first < len(items); {
		stop := first + 1
		kind := min(items[first].shape, letter)
		word, form := items[first].char, items[first].shape
		for stop < len(items) && kind >= digit && min(items[stop].shape, letter) == kind {
			word = combine(word, items[stop].char)
			form = combine(form, items[stop].shape)
			stop++
		}
		for pos := first; pos < stop; pos++ {
			item := &items[pos]
			item.word, item.form, item.before = word, form, previous
			item.place = min(uint32(pos-first), 2)*3 + min(uint32(stop-pos-1), 2)
		}
		if kind >= digit {
			previous = word
		} else if kind == lineBreak {
			previous = start.char
		}
		first = stop
	}
	next := end.char
	for pos := len(items) - 1; pos >= padding; pos-- {
		item := &items[pos]
		item.after = next
		if item.shape >= digit && item.place < 3 {
			next = item.word
		} else if item.shape == lineBreak {
			next = end.char
		}
	}
	return append(items, end, end, end)
}

func triple(first, second, third uint32) uint32 {
	return combine(combine(first, second), third)
}

func features(items []symbol, pos int) [38]uint32 {
	window := items[pos : pos+2*padding+1]
	prev2, prev, here, next, next2 := window[1], window[2], window[3], window[4], window[5]
	keys := [...]uint32{
		0, prev2.shape, prev.shape, here.shape, next.shape, next2.shape,
		combine(prev.shape, here.shape), combine(here.shape, next.shape),
		triple(prev2.shape, prev.shape, here.shape), triple(prev.shape, here.shape, next.shape),
		triple(here.shape, next.shape, next2.shape), here.place, here.form,
		combine(here.shape, here.place), combine(here.form, here.place),
		combine(prev.shape, next.shape),
		prev2.char, prev.char, here.char, next.char, next2.char,
		combine(prev2.char, prev.char), combine(prev.char, here.char),
		combine(here.char, next.char), combine(next.char, next2.char),
		triple(window[0].char, prev2.char, prev.char), triple(prev2.char, prev.char, here.char),
		triple(prev.char, here.char, next.char), triple(here.char, next.char, next2.char),
		triple(next.char, next2.char, window[6].char),
		here.word, here.before, here.after, combine(here.word, here.place),
		combine(here.before, here.place), combine(here.after, here.place),
		combine(here.before, here.shape), combine(here.after, here.shape),
	}
	for slot, key := range keys {
		hash := key ^ uint32(slot+1)*0x9e3779b9
		hash = (hash ^ (hash >> 16)) * 0x85ebca6b
		hash ^= hash >> 13
		if slot < 16 {
			keys[slot] = hash % shapeRows
		} else {
			keys[slot] = shapeRows + hash%(featureRows-shapeRows)
		}
	}
	return keys
}

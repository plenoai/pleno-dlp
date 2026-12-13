package builtin

import (
	"bytes"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestNameScanHanPages(test *testing.T) {
	for char := rune(0x3400); char <= utf8.MaxRune; char++ {
		if (japaneseNameScript(char) == nameHan) != unicode.Is(unicode.Han, char) {
			test.Fatalf("Han classification differs at %U", char)
		}
	}
}

func TestNameScanSpaces(test *testing.T) {
	for _, first := range nameSpace {
		for _, second := range nameSpace {
			for _, tail := range []string{"", "春", "A", "\r\n", "\u2002", "\xc2", "\xe3\x80", "\xff"} {
				text := []byte(string(first) + string(second) + tail)
				if !bytes.Equal(trimNameSpace(text), bytes.TrimLeft(text, nameSpace)) {
					test.Fatalf("name space trimming differs for %q", text)
				}
			}
		}
	}
}

func TestNameScanLookaheadWidths(test *testing.T) {
	text := []byte("桜𠮷カ\xffな\uFFFD")
	var scan nameScanner
	for pos := 0; pos < len(text); {
		char, width := utf8.DecodeRune(text[pos:])
		scan.runeAt(text, pos)
		for end := pos + 1; end <= pos+width; end++ {
			want, size := utf8.DecodeRune(text[pos:end])
			if got, length := scan.decode(text[:end], pos); got != want || length != size {
				test.Fatalf("cached decode at [%d:%d] = (%U, %d), want (%U, %d)", pos, end, got, length, want, size)
			}
		}
		if scan.current.script != japaneseNameScript(char) {
			test.Fatalf("cached script differs at %d", pos)
		}
		pos += width
	}
}

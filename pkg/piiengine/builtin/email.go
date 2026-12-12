package builtin

import (
	"bytes"
	"strings"
)

func asciiAlnum(char byte) bool {
	return char >= '0' && char <= '9' || char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z'
}

func emailAt(text []byte, at int) (int, int) {
	start, end := at, at+1
	for start > 0 && at-start <= 64 {
		char := text[start-1]
		if !asciiAlnum(char) && !strings.ContainsRune("._%+-'", rune(char)) {
			break
		}
		start--
	}
	if start < at && text[start] == '\'' {
		start++
	}
	if start == at || at-start > 64 || text[start] == '.' || text[at-1] == '.' ||
		start > 0 && text[start-1] == '@' || bytes.Contains(text[start:at], []byte("..")) {
		return 0, 0
	}
	for end < len(text) && end-start <= 254 && (asciiAlnum(text[end]) || text[end] == '-' || text[end] == '.') {
		end++
	}
	if end < len(text) && (text[end] == '_' || text[end] == '@') {
		return 0, 0
	}
	if text[end-1] == '.' {
		end--
	}
	domain := text[at+1 : end]
	dot := bytes.LastIndexByte(domain, '.')
	if end-start > 254 || dot < 1 || len(domain)-dot < 3 {
		return 0, 0
	}
	for label := range bytes.SplitSeq(domain, []byte(".")) {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return 0, 0
		}
	}
	for _, char := range domain[dot+1:] {
		if char < 'A' || char > 'Z' && char < 'a' || char > 'z' {
			return 0, 0
		}
	}
	return start, end
}

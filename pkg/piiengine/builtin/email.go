package builtin

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

const (
	emailLocalLimit    = 64
	emailAngleOpen     = "<＜〈《⟨"
	emailAngleBoundary = emailAngleOpen + ">＞〉》⟩\r\n"
)

func asciiAlnum(char byte) bool {
	return char >= '0' && char <= '9' || char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z'
}

func emailAt(text []byte, at int) (int, int) {
	start, end := emailCandidateAt(text, at)
	if end == 0 || text[start] != '"' && insideUnclosedAngleLocal(text, start, end) {
		return 0, 0
	}
	quoteLimit := min(at+emailLocalLimit, len(text))
	for offset := end; offset+1 < quoteLimit; {
		closing := bytes.Index(text[offset:quoteLimit], []byte(`"@`))
		if closing < 0 {
			break
		}
		offset += closing + 1
		left, right := emailCandidateAt(text, offset)
		if left < start && right > offset {
			return 0, 0
		}
	}
	return start, end
}

func insideUnclosedAngleLocal(text []byte, start, end int) bool {
	const padding = " \t\u00a0\u202f　"
	prefix := text[max(0, start-contextSize):start]
	content := bytes.TrimRight(prefix, padding)
	if len(content) == 0 {
		return false
	}
	before, _ := utf8.DecodeLastRune(content)
	switch before {
	case ',', '，', '、', ';', '；', ':', '：', '=':
		return false
	}
	for pos := len(content); ; {
		if pos == 0 {
			return false
		}
		char, width := utf8.DecodeLastRune(content[:pos])
		pos -= width
		if char == '"' && !emailQuoteEscaped(content, pos, 0) {
			before, _ := utf8.DecodeLastRune(bytes.TrimRight(content[:pos], padding))
			if !strings.ContainsRune(emailAngleOpen, before) {
				return false
			}
			break
		}
		if strings.ContainsRune(emailAngleBoundary, char) {
			return false
		}
	}
	limit := start + min(len(text)-start, contextSize)
	for pos := end; pos < limit; {
		char, width := utf8.DecodeRune(text[pos:limit])
		if strings.ContainsRune(emailAngleBoundary, char) {
			break
		}
		if char == '"' && !emailQuoteEscaped(text, pos, end) {
			return false
		}
		pos += width
	}
	return true
}

func emailCandidateAt(text []byte, at int) (int, int) {
	const addressLimit = 254
	start, end := at, at+1
	quoted := start > 0 && text[start-1] == '"'
	if quoted {
		start = quotedEmailStart(text, at)
	} else {
		for start > 0 && at-start < emailLocalLimit+addressLimit+8 && emailLocalChar(text[start-1]) {
			start--
		}
		start = emailLocalStart(text, start, at)
	}
	if start == at || at-start > emailLocalLimit+3 || start > 0 && text[start-1] == '@' {
		return 0, 0
	}
	for end < len(text) && end-start <= addressLimit+6 && emailDomainChar(text[end]) {
		end++
	}
	unwrapped := start
	if !quoted {
		start = trimEmailWrapper(text, start, at, end)
	}
	if start == at || at-start > emailLocalLimit || !quoted && (text[start] == '.' || text[at-1] == '.' || bytes.Contains(text[start:at], []byte(".."))) {
		return 0, 0
	}
	if end < len(text) && (emailDomainChar(text[end]) || text[end] == '@' || text[end] == '_' && start == unwrapped) {
		return 0, 0
	}
	for end > at+1 && text[end-1] == '.' {
		end--
	}
	if end-start > addressLimit || !validEmailDomain(text[at+1:end]) {
		return 0, 0
	}
	return start, end
}

func emailLocalStart(text []byte, start, at int) int {
	if bytes.IndexByte(text[start:at], '=') >= 0 {
		prefix := bytes.TrimRight(text[max(0, start-16):start], " \t　")
		before, _ := utf8.DecodeLastRune(prefix)
		if strings.ContainsRune(emailAngleOpen, before) {
			return start
		}
		if value := emailQueryValueStart(text, start, at); value > start {
			return value
		}
	}
	if start > 0 && emailLocalChar(text[start-1]) {
		return at
	}
	if start > 0 && text[start-1] == '@' {
		separator := start
		for separator < at && emailDomainChar(text[separator]) {
			separator++
		}
		if separator == at || !validEmailDomain(text[start:separator]) {
			return at
		}
		value := emailFieldValueStart(text, separator+1, at)
		switch text[separator] {
		case '|', '/':
			return value
		case '&', '?':
			if value > separator+1 {
				return value
			}
		}
		return at
	}
	return emailFieldValueStart(text, start, at)
}

func emailQueryValueStart(text []byte, start, at int) int {
	floor := at - contextSize
	token := start
	for ; token > 0 && token > floor; token-- {
		char := text[token-1]
		if !emailLocalChar(char) && strings.IndexByte(":@,;[]", char) < 0 {
			break
		}
	}
	uri := text[token:at]
	separator := bytes.IndexByte(uri, '?')
	if separator < 0 || !emailQueryResource(uri[:separator]) {
		if token != floor {
			return start
		}
		separator = bytes.IndexAny(uri, "?&")
		if token < start && token+separator >= start {
			before := text[start-1]
			if before != '@' && !emailLocalChar(before) {
				return start
			}
		}
	}
	if separator < 0 || bytes.IndexByte(uri, '#') >= 0 {
		return start
	}
	query := uri[separator+1:]
	parameter := query[bytes.LastIndexByte(query, '&')+1:]
	if equal := bytes.IndexByte(parameter, '='); equal > 0 {
		return at - len(parameter) + equal + 1
	}
	return start
}

func emailQueryResource(resource []byte) bool {
	if bytes.Contains(resource, []byte("://")) || bytes.HasPrefix(resource, []byte("//")) {
		return true
	}
	const mailto = "mailto"
	colon := bytes.LastIndexByte(resource, ':')
	return colon >= len(mailto) && bytes.EqualFold(resource[colon-len(mailto):colon], []byte(mailto))
}

func emailLocalChar(char byte) bool {
	return asciiAlnum(char) || strings.IndexByte(".!#$%&'*+-/=?^_`{|}~", char) >= 0
}

func emailDomainChar(char byte) bool {
	return asciiAlnum(char) || char == '-' || char == '.'
}

func validEmailDomain(domain []byte) bool {
	dot := bytes.LastIndexByte(domain, '.')
	if dot < 1 || len(domain)-dot < 3 {
		return false
	}
	for label := range bytes.SplitSeq(domain, []byte(".")) {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	topLevel := domain[dot+1:]
	if len(topLevel) >= 5 && bytes.EqualFold(topLevel[:4], []byte("xn--")) {
		return true
	}
	for _, char := range topLevel {
		if char < 'A' || char > 'Z' && char < 'a' || char > 'z' {
			return false
		}
	}
	return true
}

func numberInEmail(text []byte, start, end int) bool {
	limit := min(start+64, len(text))
	for pos := end; pos < limit; pos++ {
		if text[pos] == '@' {
			left, right := emailAt(text, pos)
			if right > end && left <= start {
				return true
			}
			break
		}
		if !emailLocalChar(text[pos]) {
			break
		}
	}
	if bytes.IndexByte(text[max(0, start-63):start], '"') < 0 {
		return false
	}
	for offset := end; offset+1 < limit; {
		closing := bytes.Index(text[offset:limit], []byte(`"@`))
		if closing < 0 {
			break
		}
		offset += closing + 1
		left, right := emailAt(text, offset)
		if right > end && left <= start {
			return true
		}
	}
	return false
}

func emailFieldValueStart(text []byte, start, at int) int {
	if equal := bytes.IndexByte(text[start:at], '='); equal > 0 && emailField(text[start:start+equal]) {
		return start + equal + 1
	}
	return start
}

func emailField(key []byte) bool {
	for _, char := range key {
		if !asciiAlnum(char) && char != '_' && char != '-' {
			return false
		}
	}
	if len(key) >= 4 && bytes.EqualFold(key[len(key)-4:], []byte("mail")) {
		return true
	}
	for _, field := range [...]string{"email_address", "emailAddress", "to", "from", "cc", "bcc", "recipient", "recipients", "sender", "reply-to", "reply_to", "replyTo"} {
		if bytes.EqualFold(key, []byte(field)) {
			return true
		}
	}
	return false
}

func trimEmailWrapper(text []byte, start, at, end int) int {
	if start == at || end == len(text) {
		return start
	}
	open, close := text[start], text[end]
	if open == '{' && close == '}' {
		return start + 1
	}
	if open != close || strings.IndexByte("'*_`~|", open) < 0 {
		return start
	}
	width := 1
	for start+width < at && text[start+width] == open && end+width < len(text) && text[end+width] == close {
		width++
	}
	if close == '_' && end+width < len(text) && (asciiAlnum(text[end+width]) || text[end+width] == '_' || text[end+width] == '@') {
		return start
	}
	return start + width
}

func quotedEmailStart(text []byte, end int) int {
	if end < 2 || text[end-1] != '"' {
		return end
	}
	floor := max(0, end-emailLocalLimit)
	if emailQuoteEscaped(text, end-1, floor) {
		return end
	}
	for start := end - 2; start >= floor && text[start] >= ' ' && text[start] <= '~'; start-- {
		if text[start] == '"' && !emailQuoteEscaped(text, start, floor) {
			if start > 0 {
				before := text[start-1]
				if before == '\\' || emailLocalChar(before) && strings.IndexByte("='*_`~|{/", before) < 0 {
					return end
				}
			}
			return start
		}
	}
	return end
}

func emailQuoteEscaped(text []byte, pos, floor int) bool {
	start := pos
	for start > floor && text[start-1] == '\\' {
		start--
	}
	return (pos-start)%2 != 0
}

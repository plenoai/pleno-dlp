package builtin

import (
	"bytes"
	"unicode/utf8"
)

type redactionNameField uint8

const (
	redactionSharedContact redactionNameField = iota
	redactionOrganizationName
	redactionPersonalName
)

func redactionNameAt(text []byte, pos int, char rune, width int) (int, int) {
	label := text[max(0, pos-nameLookBehind):pos]
	switch char {
	case ':', '：', '=', '＝', 'は', 'が', '　':
	case ' ':
		if pos > 0 && text[pos-1] >= utf8.RuneSelf {
			break
		}
		if pos == 0 || nameLowerASCII(text[pos-1]) != 's' {
			return 0, 0
		}
		verb, key := latinLabelWord(label)
		if string(verb.bytes()) != "is" && string(verb.bytes()) != "was" {
			return 0, 0
		}
		label = key
	default:
		return 0, 0
	}
	label = bytes.TrimSuffix(bytes.TrimRight(label, nameFieldEnd), []byte("**"))
	var kind redactionNameField
	switch {
	case redactionContactLabel(label):
		kind = redactionSharedContact
	case redactionOrganizationLabel(label):
		kind = redactionOrganizationName
	case nameFieldContext(label) == nameField:
		kind = redactionPersonalName
	default:
		return 0, 0
	}
	limit := min(len(text), pos+width+nameLookAhead)
	field := bytes.TrimLeft(text[pos+width:limit], nameOpen)
	value := contactNameAfterTitle(field)
	start := limit - len(value)
	titled := len(value) < len(field)
	if kind == redactionPersonalName {
		value = slashDelimitedName(value, limit == len(text))
		if len(value) == 0 {
			return 0, 0
		}
	} else if name := nameBeforeNextField(value); name != 0 {
		value = value[:name]
	}
	end := redactionNameLength(value, titled, kind)
	if end == 0 || start+end == limit && limit < len(text) || kind == redactionPersonalName && end != len(value) {
		return 0, 0
	}
	return start, start + end
}

func redactionOrganizationLabel(label []byte) bool {
	if bytesHaveSuffix(label, "会社名", "企業名", "組織名", "団体名", "会社の名前", "組織の名前",
		"部署名", "部門名", "チーム名", "部署の名前", "チームの名前") {
		return true
	}
	word, remaining := latinLabelWord(label)
	if string(word.bytes()) != "name" {
		return false
	}
	modifier, _ := latinLabelWord(remaining)
	switch string(modifier.bytes()) {
	case "company", "organization", "organisation", "business", "vendor", "supplier",
		"branch", "department", "division", "office", "group", "team":
		return true
	}
	return false
}

func slashDelimitedName(value []byte, complete bool) []byte {
	slash := bytes.IndexAny(value, "/／")
	if slash <= 0 {
		return nil
	}
	name := bytes.TrimRight(value[:slash], nameSpace)
	after := bytes.TrimLeft(value[slash:], "/／")
	if len(name) < slash || len(trimNameSpace(after)) < len(after) {
		return name
	}
	if len(after) == 0 && !complete {
		return nil
	}
	char, width := utf8.DecodeRune(after)
	if nameEndingAfter(after, after, char, width, false) == nameBoundary || nameFollowingField(after) {
		return name
	}
	return nil
}

func redactionRole(value []byte, end int) bool {
	name := value[:end]
	role, remaining := latinLabelWord(name)
	switch string(role.bytes()) {
	case "":
		return len(contactNameAfterTitle(name)) == 0 || bytesHavePrefix(value[end:], "部長", "課長") &&
			!bytes.ContainsAny(name, nameSpace) && japaneseOrganizationName(value[:end+len("部長")])
	case "director", "officer", "president", "chairperson", "engineer", "analyst", "specialist":
		if len(remaining) == 0 {
			return true
		}
		rank, _ := latinLabelWord(remaining)
		switch string(rank.bytes()) {
		case "senior", "junior", "principal", "chief", "executive", "managing", "vice", "assistant", "associate", "deputy":
			return true
		}
	}
	return false
}

func redactionFieldRoleAt(text []byte, start, end int) bool {
	if !redactionRole(text[start:], end-start) {
		return false
	}
	left := text[max(0, start-nameLookBehind):start]
	before, _ := utf8.DecodeLastRune(left)
	return nameContextBefore(left, before) == nameField
}

func redactionCorporateSuffix(next []byte) bool {
	char, width := utf8.DecodeRune(next)
	if char != ',' && char != '，' {
		return false
	}
	suffix := trimNameSpace(next[width:])
	end, _, _ := latinNameWord(suffix, 0)
	return bytesHasFoldSuffix(suffix[:end], "corporation", "inc", "llc", "ltd", "corp", "co", "plc", "limited") && !nameFollowingField(suffix)
}

func redactionNamePredicate(rest []byte) bool {
	next := trimNameSpace(rest)
	char, width := utf8.DecodeRune(next)
	if japaneseNameEnding(next, char, width) == nameHonorific {
		end := width
		for end < len(next) && japaneseNameEnding(next[:end], char, width) != nameHonorific {
			_, size := utf8.DecodeRune(next[end:])
			end += size
		}
		rest = next[end:]
		next = trimNameSpace(rest)
		char, width = utf8.DecodeRune(next)
	}
	return nameEndingAfter(rest, next, char, width, false).isPredicate()
}

func redactionContactLabel(label []byte) bool {
	if bytesHaveSuffix(label, "窓口", "受付", "共有先", "問い合わせ先", "問合せ先", "問合わせ先", "代表", "代表番号") {
		return true
	}
	if modifier, found := bytes.CutSuffix(label, []byte("連絡先")); found {
		return sharedJapaneseContactModifier(modifier)
	}
	word, remaining := latinLabelWord(label)
	switch string(word.bytes()) {
	case "desk", "helpdesk", "mailbox", "inbox", "reception":
		return true
	case "contact":
		modifier, _ := latinLabelWord(remaining)
		switch string(modifier.bytes()) {
		case "shared", "team", "group", "department", "company", "organization", "organisation", "business", "vendor", "supplier",
			"service", "technical", "support", "billing", "mailbox", "general", "office", "representative":
			return true
		}
	}
	return false
}

func contactNameAfterTitle(field []byte) []byte {
	end, _, _ := latinNameWord(field, 0)
	if end > 0 {
		title, _ := latinLabelWord(field[:end])
		if title.size == end && latinNameTitle(title.bytes()) {
			rest := bytes.TrimPrefix(field[end:], []byte("."))
			if value := bytes.TrimLeft(rest, nameOpen); len(value) < len(rest) {
				return value
			}
		}
	} else {
		for _, role := range []string{"代表取締役", "社長", "部長", "課長", "主任", "教授", "医師"} {
			if rest, found := bytes.CutPrefix(field, []byte(role)); found {
				return bytes.TrimLeft(rest, nameOpen)
			}
		}
	}
	return field
}

func redactionNameLength(value []byte, titled bool, kind redactionNameField) int {
	var scan nameScanner
	first, _ := scan.decode(value, 0)
	var end int
	switch {
	case latinNameUpper(first):
		end = latinNameAt(value, nameField)
	case scan.current.script != 0:
		end = scan.japaneseNameAt(value, 0, nil, 0, nameField)
	}
	if end == 0 {
		return 0
	}
	parts := 0
	for part := range bytes.FieldsSeq(value[:end]) {
		if nameFieldContext(part) != nameUnmarked || sharedJapaneseContactModifier(part) ||
			bytesHaveSuffix(part, "案内", "専用", "ダイヤル", "電話", "アドレス", "本社") ||
			bytesHasFoldSuffix(part, "hotline", "helpline", "inquiries", "enquiries", "switchboard", "directory", "center", "centre") {
			return 0
		}
		parts++
	}
	next := trimNameSpace(value[end:])
	if nameTrailingSlash(next) {
		return 0
	}
	if kind != redactionSharedContact && redactionRole(value, end) {
		return 0
	}
	multiple := parts >= 2 || scan.current.script == nameKatakana && bytes.Contains(value[:end], []byte("・"))
	if kind == redactionOrganizationName {
		if !redactionCorporateSuffix(next) && (multiple || redactionNamePredicate(value[end:])) {
			return end
		}
		return 0
	}
	char, width := utf8.DecodeRune(next)
	if titled || multiple || japaneseNameEnding(next, char, width) == nameHonorific {
		return end
	}
	if count := utf8.RuneCount(value[:end]); scan.current.script == nameHan && count >= 3 && count <= 6 {
		return end
	}
	return 0
}

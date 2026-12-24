package builtin

import (
	"bytes"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	nameWideSpace    = "　"
	nameNoBreakSpace = "\u00a0"
	nameSpace        = " \t" + nameWideSpace + nameNoBreakSpace
	nameOpen         = nameSpace + "'\"“‘「『"
	nameFieldEnd     = nameOpen + "”’」』"
	nameLookBehind   = 96
	nameLookAhead    = 192
)

type nameContext uint8

const (
	nameUnmarked nameContext = iota
	nameExcluded
	nameField
	nameTitle
	nameGreeting
	nameIntroduction
	nameAction
	nameUnchecked
)

type nameEnding uint8

const (
	nameContinues nameEnding = iota
	nameBoundary
	namePredicate
	nameLatinPredicate
	nameHonorific
	nameCopula
)

func (ending nameEnding) isPredicate() bool {
	return ending == namePredicate || ending == nameLatinPredicate
}

type nameRune struct {
	position int
	char     rune
	width    uint8
	script   nameScript
}

type namePart struct {
	start     int
	end       int
	limit     int
	particle  int
	ending    nameEnding
	runOffset uint8
}

// reusable reports whether a cached part cannot change with more text: it was
// read up to the current end, or a sentence or line ends before its limit.
func (scan *nameScanner) reusable(part namePart, text []byte, start int) bool {
	if part.start != start || part.limit == 0 || part.limit > len(text) {
		return false
	}
	return part.limit == len(text) || scan.sentenceEndsBefore(text, start, part.limit)
}

// sentenceEndsBefore finds the first line break or 。 at or after start once and
// reuses it for later positions, so the search stays linear in the window size.
func (scan *nameScanner) sentenceEndsBefore(text []byte, start, limit int) bool {
	if start < scan.sentenceStart || start > scan.sentenceEnd {
		scan.sentenceStart, scan.sentenceEnd, scan.sentenceWidth = start, start, 0
	}
	for scan.sentenceWidth == 0 && scan.sentenceEnd < limit {
		switch char := text[scan.sentenceEnd]; {
		case char == '\n' || char == '\r':
			scan.sentenceWidth = 1
		case char == "。"[0] && bytes.HasPrefix(text[scan.sentenceEnd:], []byte("。")):
			scan.sentenceWidth = len("。")
		case char == "。"[0] && len(text)-scan.sentenceEnd < len("。"):
			return false
		default:
			scan.sentenceEnd++
		}
	}
	return scan.sentenceWidth != 0 && scan.sentenceEnd+scan.sentenceWidth <= limit
}

type nameScanner struct {
	runes    [64]nameRune
	parts    [8]namePart
	current  nameRune
	previous nameRune

	sentenceStart, sentenceEnd, sentenceWidth int
}

func (scan *nameScanner) runeSlot(pos, limit int) (*nameRune, bool) {
	slot := &scan.runes[pos&(len(scan.runes)-1)]
	return slot, slot.position == pos && slot.width != 0 && pos+int(slot.width) <= limit
}

func (scan *nameScanner) runeAt(text []byte, pos int) nameRune {
	slot, found := scan.runeSlot(pos, len(text))
	if found {
		return *slot
	}
	char, width := utf8.DecodeRune(text[pos:])
	decoded := nameRune{position: pos, char: char, width: uint8(width), script: japaneseNameScript(char)}
	if char != utf8.RuneError || width > 1 {
		*slot = decoded
	}
	return decoded
}

func (scan *nameScanner) decode(text []byte, pos int) (rune, int) {
	scan.previous = scan.current
	if slot, found := scan.runeSlot(pos, len(text)); found {
		scan.current = *slot
		return slot.char, int(slot.width)
	}
	char, width := utf8.DecodeRune(text[pos:])
	scan.current = nameRune{position: pos, char: char, width: uint8(width), script: japaneseNameScript(char)}
	return char, width
}

func (scan *nameScanner) before(text []byte, pos int) (rune, nameScript) {
	if pos == 0 {
		return utf8.RuneError, 0
	}
	if previous := text[pos-1]; previous < utf8.RuneSelf {
		return rune(previous), 0
	}
	if scan.current.position+int(scan.current.width) == pos && scan.current.width != 0 {
		return scan.current.char, scan.current.script
	}
	char, _ := utf8.DecodeLastRune(text[:pos])
	return char, japaneseNameScript(char)
}

func (scan *nameScanner) nameAt(text []byte, pos int, char rune) int {
	var script nameScript
	if scan.current.position == pos {
		script = scan.current.script
	}
	if script == 0 && !latinNameUpper(char) {
		return pos
	}
	before, previousScript := scan.previous.char, scan.previous.script
	if scan.previous.width == 0 || scan.previous.position+int(scan.previous.width) != pos {
		before, previousScript = scan.before(text, pos)
	}
	if previousScript == nameHan || previousScript == nameKatakana {
		if script != 0 {
			return pos
		}
	} else if previousScript == nameHiragana {
		if script == nameHiragana {
			if before != 'は' && before != 'が' && before != 'の' {
				return pos
			}
		} else {
			switch before {
			case 'は', 'が', 'を', 'に', 'の', 'と', 'で', 'へ', 'も', 'し', 'り', 'ら', 'て', 'た':
			default:
				return pos
			}
		}
	} else if before == '@' || before == '_' || before == '.' || before == '-' ||
		before == '’' || before < utf8.RuneSelf && asciiAlnum(byte(before)) || unicode.Is(unicode.Latin, before) {
		return pos
	}
	left := text[max(0, pos-nameLookBehind):pos]
	right := text[pos:min(len(text), pos+nameLookAhead)]
	var end int
	if script == 0 {
		lead := nameContextBefore(left, before)
		if lead == nameExcluded || lead == nameUnmarked && followsLatinNameWord(left) {
			return pos
		}
		end = latinNameAt(right, lead)
	} else {
		lead := nameUnchecked
		if script == nameHiragana && previousScript != 0 {
			lead = nameContextBefore(left, before)
			if lead == nameExcluded || lead == nameUnmarked {
				return pos
			}
		}
		end = scan.japaneseNameAt(text[:pos+len(right)], pos, left, before, lead)
	}
	if end == 0 {
		end = scan.nameInFieldValue(text, pos, left, before, script)
	}
	if end == 0 {
		return pos
	}
	field := nameValueContext(left)
	if field == nameExcluded {
		return pos
	}
	if nameTrailingSlash(trimNameSpace(right[end:])) {
		if field != nameField && nameContextBefore(left, before) != nameField {
			return pos
		}
		if len(right) < len(text)-pos && !nameTrailingSlash(trimNameSpace(text[pos+end:])) {
			return pos
		}
	}
	return pos + end
}

func nameContextBefore(left []byte, before rune) nameContext {
	switch before {
	case ':', '：', '=', '＝', ' ', '\t', '　', '\u00a0', '\'', '"', '“', '‘', '「', '『':
		left = bytes.TrimRight(left, nameOpen)
	case 'は', 'が', 'の', '、', '\n':
	default:
		return nameUnmarked
	}
	if len(left) == 0 {
		return nameUnmarked
	}
	left = bytes.TrimSuffix(left, []byte("**"))
	last, width := utf8.DecodeLastRune(left)
	key := left[:len(left)-width]
	switch last {
	case ':', '：', '=', '＝', 'は', 'が':
		key = bytes.TrimRight(key, nameFieldEnd)
		return nameFieldContext(bytes.TrimSuffix(key, []byte("**")))
	case 'の':
		if lead := japaneseNameContext(bytes.TrimRight(key, nameFieldEnd)); lead == nameField {
			return lead
		}
		return nameUnmarked
	case '、':
		if bytesHaveSuffix(bytes.TrimRight(key, nameFieldEnd), "私", "僕", "わたし", "はじめまして", "初めまして") {
			return nameIntroduction
		}
	case '\n':
		key = bytes.TrimRight(key, nameFieldEnd)
		previousLine := key[bytes.LastIndexByte(key, '\n')+1:]
		previousLine = bytes.Trim(previousLine, nameSpace+",!\r")
		if bytesHasFoldSuffix(previousLine, "regards", "sincerely", "thanks", "thank you", "respectfully") {
			return nameAction
		}
	}
	if last >= utf8.RuneSelf {
		return japaneseNameContextEnding(left, last)
	}
	return latinNameContext(left)
}

func nameValueContext(left []byte) nameContext {
	if bytes.IndexByte(left, ':') < 0 && bytes.IndexByte(left, '=') < 0 && bytes.IndexByte(left, 's') < 0 && bytes.IndexByte(left, 'S') < 0 &&
		!bytes.Contains(left, []byte("：")) && !bytes.Contains(left, []byte("＝")) &&
		!bytes.Contains(left, []byte("は")) && !bytes.Contains(left, []byte("が")) {
		return nameUnmarked
	}
	implicit := nameUnmarked
	for end := len(left); end > 0; {
		char, width := utf8.DecodeLastRune(left[:end])
		start := end - width
		switch char {
		case ':', '：', '=', '＝':
			key := bytes.TrimRight(left[:start], nameFieldEnd)
			return nameFieldContext(bytes.TrimSuffix(key, []byte("**")))
		case 'は', 'が':
			if implicit == nameUnmarked {
				key := bytes.TrimRight(left[:start], nameFieldEnd)
				implicit = nameFieldContext(bytes.TrimSuffix(key, []byte("**")))
			}
		case 's', 'S':
			if implicit == nameUnmarked && start > 0 && bytes.IndexByte([]byte("iIaA"), left[start-1]) >= 0 {
				after, _ := utf8.DecodeRune(left[end:])
				if strings.ContainsRune(nameOpen, after) {
					word, key := latinLabelWord(left[:end])
					if string(word.bytes()) == "is" || string(word.bytes()) == "was" {
						implicit = nameFieldContext(key)
					}
				}
			}
		case '\r', '\n', '|', ';', '；', '。', '！', '!', '？', '?':
			return implicit
		case '.', '．':
			after, _ := utf8.DecodeRune(left[end:])
			if end == len(left) || unicode.IsSpace(after) {
				word, _ := latinLabelWord(left[:start])
				if !latinNameTitle(word.bytes()) && (start == 0 || word.size != 1 || !latinNameUpper(rune(left[start-1]))) {
					return implicit
				}
			}
		}
		end = start
	}
	return implicit
}

func bytesHavePrefix(text []byte, choices ...string) bool {
	for _, choice := range choices {
		if bytes.HasPrefix(text, []byte(choice)) {
			return true
		}
	}
	return false
}

func bytesHaveSuffix(text []byte, choices ...string) bool {
	for _, choice := range choices {
		if bytes.HasSuffix(text, []byte(choice)) {
			return true
		}
	}
	return false
}

func nameFieldContext(key []byte) nameContext {
	if last, _ := utf8.DecodeLastRune(key); last >= utf8.RuneSelf {
		return japaneseNameContextEnding(key, last)
	}
	word, remaining := latinLabelWord(key)
	switch string(word.bytes()) {
	case "name", "contact", "owner", "recipient", "sender", "patient", "customer", "employee",
		"assignee", "approver", "reviewer", "author", "reporter", "applicant", "requester", "manager",
		"coordinator", "supervisor", "interviewer", "candidate", "witness", "signatory":
		modifier, _ := latinLabelWord(remaining)
		switch string(modifier.bytes()) {
		case "file", "folder", "project", "company", "product", "user", "login", "account", "service",
			"branch", "team", "group", "department", "organization", "organisation", "business",
			"vendor", "supplier", "package", "host", "machine", "server", "system", "repository",
			"container", "workflow", "function", "class", "variable", "display", "shared", "technical",
			"support", "billing", "domain", "contact", "mailbox", "resource", "namespace", "module",
			"application", "environment", "customer":
			if string(word.bytes()) != "name" || string(modifier.bytes()) != "contact" && string(modifier.bytes()) != "customer" {
				return nameExcluded
			}
		}
		if last, _ := utf8.DecodeLastRune(remaining); last == '_' || last == '-' || last < utf8.RuneSelf && asciiAlnum(byte(last)) {
			switch string(modifier.bytes()) {
			case "full", "first", "last", "middle", "given", "family", "legal", "preferred", "contact",
				"customer", "patient", "employee", "recipient", "sender", "applicant", "person":
			default:
				return nameExcluded
			}
		}
		return nameField
	case "by":
		if verb, _ := latinLabelWord(remaining); personByVerb(verb.bytes()) {
			return nameField
		}
	case "to":
		if verb, _ := latinLabelWord(remaining); string(verb.bytes()) == "assigned" {
			return nameField
		}
		fallthrough
	case "from", "signed":
		head := bytes.TrimRight(remaining, nameSpace)
		last, _ := utf8.DecodeLastRune(head)
		if len(head) == 0 || strings.ContainsRune("\n,;|{", last) {
			return nameField
		}
	case "username", "hostname", "filename", "email", "mailbox", "handle", "organization", "organisation", "team",
		"company", "department", "division", "office", "service", "product", "project", "vendor", "group",
		"desk", "helpdesk", "inbox", "reception":
		return nameExcluded
	}
	return nameUnmarked
}

func japaneseNameContext(key []byte) nameContext {
	last, _ := utf8.DecodeLastRune(key)
	return japaneseNameContextEnding(key, last)
}

func japaneseNameContextEnding(key []byte, last rune) nameContext {
	switch last {
	case '名', '前':
		if bytesHaveSuffix(key, "会社名", "企業名", "組織名", "部署名", "部門名", "団体名", "サービス名", "チーム名",
			"製品名", "アカウント名", "ユーザー名", "プロジェクト名", "施設名") {
			return nameExcluded
		}
		if bytesHaveSuffix(key, "氏名", "名前") {
			if bytesHaveSuffix(key[:len(key)-len("名前")], "会社の", "部署の", "チームの", "製品の", "サービスの",
				"プロジェクトの", "システムの", "ファイルの", "組織の", "アカウントの", "商品の") {
				return nameExcluded
			}
			return nameField
		}
		if bytesHaveSuffix(key, "宛名", "患者名") {
			return nameField
		}
	case '先':
		if bytesHaveSuffix(key, "共有先", "問い合わせ先", "問合せ先", "問合わせ先") {
			return nameExcluded
		}
		if modifier, found := bytes.CutSuffix(key, []byte("連絡先")); found {
			if sharedJapaneseContactModifier(modifier) {
				return nameExcluded
			}
			return nameField
		}
		if bytesHaveSuffix(key, "指名先") {
			return nameField
		}
	case '付':
		if modifier, found := bytes.CutSuffix(key, []byte("受付")); found && sharedJapaneseContactModifier(modifier) {
			return nameExcluded
		}
	case '署', '門', '口', 'ム', '号', '社', '業', '織', '体':
		if bytesHaveSuffix(key, "部署", "部門", "窓口", "システム", "代表番号", "会社", "企業", "組織", "団体", "チーム") {
			return nameExcluded
		}
	case '者':
		if bytesHaveSuffix(key, "担当者", "申請者", "契約者", "送信者", "受信者", "責任者", "承認者", "確認者",
			"作成者", "報告者", "記入者", "依頼者", "発言者", "署名者", "代表者", "患者") {
			return nameField
		}
	case '当', '人', '官', '字', '姓':
		if bytes.HasSuffix(key, []byte("法人")) {
			return nameExcluded
		}
		if bytesHaveSuffix(key, "担当", "差出人", "面接官", "名字", "苗字", "姓") {
			return nameField
		}
	case 'て':
		if bytesHaveSuffix(key, "はじめまして", "初めまして") {
			return nameIntroduction
		}
	}
	return nameUnmarked
}

func sharedJapaneseContactModifier(modifier []byte) bool {
	return bytesHaveSuffix(modifier, "共通", "共有", "共同", "部署", "部門", "会社", "法人", "組織", "代表", "全社", "総合")
}

type nameLabelToken struct {
	folded [24]byte
	size   int
}

func (token *nameLabelToken) bytes() []byte {
	return token.folded[:token.size]
}

func latinLabelWord(label []byte) (nameLabelToken, []byte) {
	label = bytes.TrimRight(label, " \t_-")
	end := len(label)
	for end > 0 && (label[end-1] >= 'a' && label[end-1] <= 'z' || label[end-1] >= 'A' && label[end-1] <= 'Z') {
		end--
		if end > 0 && end < len(label)-1 && label[end] >= 'A' && label[end] <= 'Z' && label[end-1] >= 'a' && label[end-1] <= 'z' {
			break
		}
	}
	var token nameLabelToken
	if len(label)-end > len(token.folded) {
		return token, nil
	}
	token.size = len(label) - end
	for index, char := range label[end:] {
		token.folded[index] = nameLowerASCII(char)
	}
	return token, label[:end]
}

func nameLowerASCII(char byte) byte {
	if char >= 'A' && char <= 'Z' {
		return char + 'a' - 'A'
	}
	return char
}

func personByVerb(word []byte) bool {
	switch string(word) {
	case "written", "authored", "prepared", "submitted", "requested", "reviewed", "approved", "signed",
		"reported", "updated", "created", "confirmed", "checked", "completed", "edited", "sent", "handled":
		return true
	}
	return false
}

func latinNameTitle(word []byte) bool {
	switch string(word) {
	case "mr", "mrs", "ms", "mx", "miss", "dr", "prof", "professor", "doctor":
		return true
	}
	return false
}

func latinNameContext(left []byte) nameContext {
	left = bytes.TrimSuffix(left, []byte("."))
	word, remaining := latinLabelWord(left)
	if latinNameTitle(word.bytes()) {
		return nameTitle
	}
	switch string(word.bytes()) {
	case "dear", "hi", "hello":
		return nameGreeting
	case "is", "was":
		previous, earlier := latinLabelWord(remaining)
		switch string(previous.bytes()) {
		case "this":
			return nameIntroduction
		case "name":
			prior, _ := latinLabelWord(earlier)
			switch string(prior.bytes()) {
			case "my", "his", "her", "their":
				return nameIntroduction
			}
		}
		return nameFieldContext(remaining)
	case "am":
		if previous, _ := latinLabelWord(remaining); string(previous.bytes()) == "i" {
			return nameIntroduction
		}
	case "by":
		if previous, _ := latinLabelWord(remaining); personByVerb(previous.bytes()) {
			return nameAction
		}
	case "to":
		previous, _ := latinLabelWord(remaining)
		switch string(previous.bytes()) {
		case "assigned", "speak", "talked", "forwarded", "escalated", "wrote":
			return nameAction
		}
	case "with", "from":
		previous, _ := latinLabelWord(remaining)
		switch string(previous.bytes()) {
		case "spoke", "met", "meeting", "heard", "message", "reply", "interview", "consulted":
			return nameAction
		}
	case "contact", "ask", "cc", "email", "notify", "call", "consult", "ping", "attn", "meet":
		return nameGreeting
	}
	if bytesHasFoldSuffix(left, "dear,", "hi,", "hello,") {
		return nameAction
	}
	return nameUnmarked
}

func bytesHasFoldSuffix(text []byte, choices ...string) bool {
	for _, choice := range choices {
		start := len(text) - len(choice)
		if start >= 0 && bytes.EqualFold(text[start:], []byte(choice)) &&
			(start == 0 || !asciiAlnum(text[start-1])) {
			return true
		}
	}
	return false
}

func followsLatinNameWord(left []byte) bool {
	gap := bytes.TrimRight(left, nameSpace)
	if len(gap) == len(left) {
		return false
	}
	last := len(gap)
	for last > 0 {
		char, width := utf8.DecodeLastRune(gap[:last])
		if !unicode.Is(unicode.Latin, char) && char != '-' && char != '\'' && char != '’' {
			break
		}
		last -= width
	}
	first, _ := utf8.DecodeRune(gap[last:])
	return latinNameUpper(first)
}

func latinNameUpper(char rune) bool {
	return char >= 'A' && char <= 'Z' || char >= utf8.RuneSelf && unicode.IsUpper(char) && unicode.Is(unicode.Latin, char)
}

func latinNameAt(text []byte, lead nameContext) int {
	end, proper, words := 0, 0, 0
	var needsName, allCaps bool
	particles := 0
	for start := 0; words < 6; words++ {
		wordEnd, letters, capitals := latinNameWord(text, start)
		if wordEnd == start || letters == 0 {
			return 0
		}
		word := text[start:wordEnd]
		first, _ := utf8.DecodeRune(word)
		switch {
		case proper > 0 && letters == 1 && latinNameUpper(first) && wordEnd < len(text) && text[wordEnd] == '.':
			wordEnd++
			needsName = true
		case latinNameUpper(first):
			if letters < 2 || excludedLatinNameWord(word) || capitals > 1 && capitals != letters && !latinSurnameCase(word) {
				return 0
			}
			allCaps = allCaps || capitals == letters
			proper++
			needsName = false
		case proper > 0 && particles < 2 && latinNameParticle(word):
			particles++
			needsName = true
		default:
			return 0
		}
		end = wordEnd
		rest := text[end:]
		next := trimNameSpace(rest)
		char, width := utf8.DecodeRune(next)
		ending := nameEndingAfter(rest, next, char, width, false)
		isFieldEnd := len(rest) != len(next) && lead == nameField && nameFollowingField(next)
		if ending != nameContinues || isFieldEnd {
			if needsName || allCaps && (lead == nameUnmarked || proper < 2) {
				return 0
			}
			if lead == nameField || lead == nameTitle || lead == nameIntroduction ||
				lead == nameGreeting && (proper >= 2 || bytesHavePrefix(next, ",", "，", "、", "!")) ||
				ending == nameHonorific || proper >= 2 && (lead == nameAction || ending.isPredicate()) {
				return end
			}
			return 0
		}
		if len(rest) == len(next) {
			return 0
		}
		if lead != nameUnmarked && !needsName &&
			((proper >= 2 || lead == nameField || lead == nameTitle) && latinNameClauseBoundary(next) ||
				proper >= 2 && startsSeparateEmail(next)) {
			return end
		}
		start = len(text) - len(next)
	}
	return 0
}

func latinNameWord(text []byte, start int) (int, int, int) {
	end, letters, capitals := start, 0, 0
	for end < len(text) && end-start < 64 {
		char, width := utf8.DecodeRune(text[end:])
		switch {
		case unicode.Is(unicode.Latin, char):
			letters++
			if unicode.IsUpper(char) {
				capitals++
			}
		case end > start && unicode.IsMark(char):
		case end > start && strings.ContainsRune("'-’‐‑", char):
			next, _ := utf8.DecodeRune(text[end+width:])
			if !unicode.Is(unicode.Latin, next) || (char == '\'' || char == '’') &&
				bytesHavePrefix(text[end+width:], "s ") {
				return end, letters, capitals
			}
		default:
			return end, letters, capitals
		}
		end += width
	}
	return end, letters, capitals
}

func latinSurnameCase(word []byte) bool {
	for _, part := range strings.FieldsFunc(string(word), func(char rune) bool { return strings.ContainsRune("'-’‐‑", char) }) {
		tail := part
		for _, prefix := range []string{"Mc", "Mac", "De", "Di", "Le", "La"} {
			if suffix, found := strings.CutPrefix(part, prefix); found {
				tail = suffix
				break
			}
		}
		_, width := utf8.DecodeRuneInString(tail)
		for _, char := range tail[width:] {
			if unicode.IsUpper(char) {
				return false
			}
		}
	}
	return true
}

func latinNameParticle(word []byte) bool {
	switch string(word) {
	case "da", "de", "del", "della", "der", "den", "di", "dos", "du", "la", "le", "van", "von", "bin", "al":
		return true
	}
	return false
}

func excludedLatinNameWord(word []byte) bool {
	var folded [24]byte
	if len(word) > len(folded) {
		return false
	}
	for index, char := range word {
		folded[index] = nameLowerASCII(char)
	}
	switch string(folded[:len(word)]) {
	case "api", "id", "url", "http", "https", "html", "json", "xml", "yaml", "sql", "ssh", "tls",
		"unknown", "anonymous", "unassigned", "none", "null", "undefined", "default", "example", "new", "test", "not",
		"server", "system", "gateway", "network", "repository", "platform", "cluster", "endpoint",
		"account", "user", "username", "admin", "administrator", "developer", "build", "release",
		"file", "version", "project", "software", "service", "application", "app", "environment", "open", "source",
		"testing", "debugging", "sandbox", "console", "database", "storage", "cache", "pipeline", "workflow",
		"artifact", "module", "package", "namespace",
		"company", "corporation", "organization", "organisation", "inc", "llc", "ltd", "corp", "co", "plc",
		"limited", "industries", "systems", "solutions", "technology", "technologies", "university", "foundation",
		"department", "division", "group", "team", "office", "committee", "unit", "operations", "resources",
		"engineering", "finance", "accounting", "marketing", "administration", "assurance",
		"support", "desk", "helpdesk", "mailbox", "shared", "reception", "inbox", "contact",
		"address", "email", "phone", "name", "password", "security", "compliance", "documentation",
		"mr", "mrs", "ms", "mx", "miss", "dr", "prof", "professor", "doctor", "world":
		return true
	}
	return false
}

type nameScript uint8

const (
	nameHan nameScript = iota + 1
	nameHiragana
	nameKatakana
)

var fullHanPages = func() [256]bool {
	var pages [256]bool
	for _, span := range unicode.Han.R16 {
		if span.Stride == 1 {
			for page := (int(span.Lo) + 255) >> 8; page < (int(span.Hi)+1)>>8; page++ {
				pages[page] = true
			}
		}
	}
	return pages
}()

func japaneseNameScript(char rune) nameScript {
	switch {
	case char >= 'ぁ' && char <= 'ゖ':
		return nameHiragana
	case char >= 'ァ' && char <= 'ヺ' || char == 'ー':
		return nameKatakana
	case char == '々' || char == '〇':
		return nameHan
	case char >= 0x3400 && (char <= 0xffff && fullHanPages[char>>8] || unicode.Is(unicode.Han, char)):
		return nameHan
	}
	return 0
}

func trimNameSpace(text []byte) []byte {
	for len(text) != 0 {
		switch {
		case text[0] == ' ' || text[0] == '\t':
			text = text[1:]
		case bytes.HasPrefix(text, []byte(nameWideSpace)):
			text = text[len(nameWideSpace):]
		case bytes.HasPrefix(text, []byte(nameNoBreakSpace)):
			text = text[len(nameNoBreakSpace):]
		default:
			return text
		}
	}
	return text
}

func (scan *nameScanner) japaneseNameAt(text []byte, pos int, left []byte, before rune, lead nameContext) int {
	first := scan.current
	firstScript := first.script
	var previousEnd int
	var particlePrefixes [4][]byte
	for group := range particlePrefixes {
		cached := &scan.parts[first.position&(len(scan.parts)-1)]
		part := *cached
		if !scan.reusable(part, text, first.position) {
			part = scan.japaneseNamePart(text, first)
			if group != 0 {
				*cached = part
			}
		}
		end, ending := part.end, part.ending
		if end == first.position {
			return 0
		}
		if part.particle != 0 {
			particlePrefixes[group] = text[part.start:part.particle]
		}
		rest := text[end:]
		next := trimNameSpace(rest)
		separated := len(rest) != len(next)
		var following nameRune
		if ending == nameContinues {
			if len(next) != 0 {
				following = scan.runeAt(text, len(text)-len(next))
			}
			ending = nameEndingAfter(rest, next, following.char, int(following.width), !separated)
		}
		if separated {
			if lead == nameUnchecked {
				lead = nameContextBefore(left, before)
			}
			if lead == nameField && nameFollowingField(next) {
				ending = nameBoundary
			}
		}
		if separated && ending == nameContinues && following.script != 0 {
			if group >= 1 && firstScript != nameKatakana {
				return 0
			}
			previousEnd = end
			first = following
			continue
		}
		if firstScript == nameKatakana && bytes.HasPrefix(next, []byte("・")) && len(next) > len("・") {
			dotted := scan.runeAt(text, len(text)-len(next)+len("・"))
			if dotted.script == nameKatakana {
				first = dotted
				continue
			}
		}
		if ending == nameLatinPredicate {
			suffix := part.start + int(part.runOffset)
			if suffix > pos && japaneseNonSubjectParticle(text[suffix:end]) {
				ending = nameBoundary
				end = suffix
				if suffix == part.start {
					end = previousEnd
				}
			}
		}
		if ending == nameContinues || group == 0 && end-pos == int(first.width) && ending != nameHonorific {
			return 0
		}
		if lead == nameUnchecked {
			lead = nameContextBefore(left, before)
		}
		candidate := text[pos:end]
		if ending == nameCopula && (lead == nameUnmarked || lead == nameIntroduction) && followsJapaneseFirstPerson(left) {
			if lead == nameUnmarked && startsWithJapaneseSurname(candidate) {
				lead = nameIntroduction
			} else if excludedJapaneseSelfPredicate(candidate) {
				return 0
			}
		}
		if ending == nameHonorific && japaneseHonorificWord(candidate, text[end:]) {
			return 0
		}
		evidence := ending == nameHonorific || ending.isPredicate() && firstScript != nameHiragana
		if lead == nameExcluded || lead == nameUnmarked && !evidence || excludedJapaneseName(candidate) {
			return 0
		}
		for _, prefix := range particlePrefixes[:group+1] {
			if len(prefix) != 0 && (japaneseNameContext(prefix) != nameUnmarked || excludedJapaneseName(prefix)) {
				return 0
			}
		}
		return end - pos
	}
	return 0
}

// japaneseHonorificWord reports ordinary words whose last character is 様,
// such as 仕様 and 模様, where the preceding text is not a person.
func japaneseHonorificWord(candidate, rest []byte) bool {
	if !bytes.HasPrefix(rest, []byte("様")) {
		return false
	}
	switch string(candidate) {
	case "同", "多", "一", "異", "有", "神", "王", "殿", "貴", "何", "各":
		return true
	}
	return bytesHaveSuffix(candidate, "仕", "模")
}

func japaneseNonSubjectParticle(suffix []byte) bool {
	switch string(suffix) {
	case "を", "に", "へ", "と", "で", "の", "から", "より", "まで":
		return true
	}
	return false
}

func japaneseNameScriptAt(text []byte) nameScript {
	char, _ := utf8.DecodeRune(text)
	return japaneseNameScript(char)
}

func (scan *nameScanner) japaneseNamePart(text []byte, first nameRune) namePart {
	part := namePart{start: first.position, end: first.position, limit: len(text)}
	end := first.position + int(first.width)
	previous := first.script
	for count := 1; end < len(text); count++ {
		current := scan.runeAt(text, end)
		if current.script == 0 {
			break
		}
		if ending := japaneseNameEnding(text[end:], current.char, int(current.width)); ending != nameContinues {
			part.ending = ending
			break
		}
		if count == 12 {
			return part
		}
		if current.script != previous {
			if previous != first.script && !(previous == nameHiragana && current.char == 'ー') {
				return part
			}
			part.runOffset = uint8(end - part.start)
			if first.script == nameHan && previous == nameHan && (current.char == 'は' || current.char == 'が' || current.char == 'の') {
				part.particle = end
			}
			previous = current.script
		}
		end += int(current.width)
	}
	part.end = end
	return part
}

func excludedJapaneseName(text []byte) bool {
	for part := range bytes.FieldsSeq(text) {
		if japaneseOrganizationName(part) ||
			bytesHaveSuffix(part, "窓口", "受付", "連絡先", "問い合わせ先", "問合せ先", "受付先", "サポート", "デスク",
				"代表電話", "内線電話", "夜間当直", "当直", "日直", "宿直", "当番",
				"担当者", "責任者", "管理者", "利用者", "開発者", "ユーザー", "メンバー", "アカウント",
				"サービス", "サーバー", "システム", "環境", "プロジェクト", "リポジトリ", "コンテナ",
				"データベース", "電話番号", "メール", "共有用", "入力", "未設定", "登録済み", "未登録", "資料",
				"仕様書", "報告書", "契約書", "申請書", "申込書", "議事録", "見積書", "文書", "ファイル", "ログ",
				"設定", "画面", "機能", "処理", "データ", "手順", "内容", "情報", "結果", "予定") {
			return true
		}
		switch string(part) {
		case "不明", "匿名", "空欄", "記入例", "該当なし", "なし", "無し", "削除済み", "氏名", "住所",
			"入力不要", "未入力", "未指定", "非公開", "該当無し", "対象外",
			"担当", "上司", "本人", "全員", "担当各位", "先生", "お客様", "顧客", "患者", "連絡先", "代表",
			"お客", "皆", "みな", "みんな", "皆さん", "皆様", "お疲れ", "お世話", "ご苦労", "おかげ",
			"受付先", "共有", "共通", "営業", "開発", "総務", "人事", "法務", "経理", "代表取締役",
			"今日", "明日", "昨日", "先日", "今回", "次回", "本日", "当日", "当時",
			"今朝", "昨夜", "午前", "午後", "来週", "今週", "先週",
			"本件", "当件", "別件", "案件", "件名", "原因", "現状", "状況", "計画", "提案", "変更", "修正", "問題", "課題",
			"会議", "会場", "申請", "契約", "製品", "商品", "部品", "書類", "仕事", "作業", "工事", "弊社", "当社", "御社", "貴社",
			"自社", "他社", "政府", "議会", "裁判所", "警察", "東京", "大阪", "京都", "横浜", "名古屋", "神戸", "札幌", "日本", "海外":
			return true
		}
	}
	return false
}

func japaneseOrganizationName(part []byte) bool {
	part = bytes.TrimSuffix(part, []byte("長"))
	if bytesHavePrefix(part, "カスタマー", "株式会社", "有限会社", "合同会社", "一般社団", "公益社団", "一般財団", "医療法人") ||
		bytesHaveSuffix(part, "会社", "法人", "事業部", "本部", "支部", "支店", "営業所", "研究所", "事務所", "事業所",
			"大学", "学校", "学園", "銀行", "病院", "診療所", "役所", "役場", "協会", "協議会", "連合会", "研究会",
			"財団", "社団", "組合", "機構", "連盟", "センター", "委員会", "チーム", "グループ", "事務局") {
		return true
	}
	if bytesHaveSuffix(part, "部", "課", "室", "係", "担当") {
		for _, stem := range []string{"営業", "開発", "人事", "総務", "法務", "経理", "広報", "企画", "情報", "管理", "技術", "品質", "運用", "監査", "渉外", "製造", "販売", "物流",
			"財務", "会計", "購買", "調達", "秘書", "国際", "海外", "戦略", "経営", "生産", "設計", "研究", "教育", "研修", "編集",
			"施設", "設備", "環境", "労務", "給与", "業務", "法人", "顧客", "宣伝", "保守", "配送", "資材", "貿易"} {
			if bytes.Contains(part, []byte(stem)) {
				return true
			}
		}
	}
	last, width := utf8.DecodeLastRune(part)
	stem := part[:len(part)-width]
	switch last {
	case '館':
		if bytesHaveSuffix(stem, "博物", "美術", "記念", "公民", "文化会", "市民会", "区民会") {
			return true
		}
		fallthrough
	case '所', '場', '棟':
		return bytesHaveSuffix(stem, "案内", "相談", "観光", "救護", "給水", "検査", "試験", "観測", "研修", "出張", "集会",
			"展示", "資料", "図書", "交流", "診察", "待合", "休憩", "駐車", "駐輪")
	case '室', '部', '課', '係', '局':
		return bytesHaveSuffix(stem, "案内", "受付", "相談", "救護", "研修", "展示", "資料", "図書",
			"診察", "待合", "調整", "調査", "連絡", "庶務", "支援", "推進", "事務")
	case '当':
		head, found := bytes.CutSuffix(part, []byte("担当"))
		return found && bytesHaveSuffix(head, "案内", "受付", "相談", "連絡", "調整", "支援")
	}
	return false
}

func nameEndingAfter(rest, next []byte, char rune, width int, checkedJapanese bool) nameEnding {
	if len(next) == 0 {
		return nameBoundary
	}
	if !checkedJapanese {
		if ending := japaneseNameEnding(next, char, width); ending != nameContinues {
			return ending
		}
	}
	switch char {
	case '\'', '’':
		if bytesHavePrefix(next[width:], "s ") {
			if bytesHavePrefix(next[width+2:], "approval", "signature", "feedback", "reply", "response",
				"report", "message", "email", "presentation", "comments", "review", "request") {
				return namePredicate
			}
			return nameContinues
		}
		return nameBoundary
	case '.', '．':
		after, _ := utf8.DecodeRune(next[width:])
		if width == len(next) || unicode.IsSpace(after) || strings.ContainsRune("。！？)]）】」』”", after) {
			return nameBoundary
		}
	case '(':
		if len(rest) != len(next) || japaneseNameScriptAt(next[width:]) != 0 {
			return nameBoundary
		}
	case '/', '／':
		if comment, found := bytes.CutPrefix(next, []byte("//")); found {
			first, _ := utf8.DecodeRune(comment)
			if len(rest) != len(next) && (len(comment) == 0 || unicode.IsSpace(first)) {
				return nameBoundary
			}
			return nameContinues
		}
		if nameTrailingSlash(next) || nameFollowingField(trimNameSpace(next[width:])) {
			return nameBoundary
		}
	case ',', '，', '、', ';', '；', '。', '！', '?', '？', '!', '…', ')', '）', ']', '】', '}', '」', '』', '"', '”', '<', '（', '|', '\r', '\n':
		return nameBoundary
	case ':', '：', '=', '＝':
		return nameContinues
	}
	if len(rest) != len(next) && (unicode.IsNumber(char) || char == '+' || char == '＋') {
		return nameBoundary
	}
	if len(rest) != len(next) && char >= 'a' && char <= 'z' && latinNamePredicate(next) {
		return nameLatinPredicate
	}
	return nameContinues
}

func nameTrailingSlash(next []byte) bool {
	if after, found := bytes.CutPrefix(next, []byte("/")); found {
		next = after
	} else if after, found := bytes.CutPrefix(next, []byte("／")); found {
		next = after
	} else {
		return false
	}
	next = trimNameSpace(next)
	if len(next) == 0 {
		return true
	}
	char, _ := utf8.DecodeRune(next)
	return char == '\r' || char == '\n'
}

func japaneseNameEnding(rest []byte, char rune, width int) nameEnding {
	switch char {
	case 'さ', '様', '氏', '殿', '先', 'く', '君', 'ち', '部', '課', '主', '教', '医':
		for _, title := range []string{"さん", "さま", "様", "氏", "殿", "先生", "くん", "君", "ちゃん",
			"部長", "課長", "主任", "教授", "医師"} {
			if !bytes.HasPrefix(rest, []byte(title)) {
				continue
			}
			after, _ := utf8.DecodeRune(rest[len(title):])
			if japaneseNameScript(after) == 0 && !unicode.IsLetter(after) && !unicode.IsNumber(after) ||
				strings.ContainsRune("はがをにへとでものかよりあほお願すご宛方", after) {
				return nameHonorific
			}
		}
	case 'と':
		after := rest[width:]
		if bytesHavePrefix(after, "申します", "申しました", "申し上げます", "いいます", "言います", "お呼び") {
			return namePredicate
		}
		fallthrough
	case 'が', 'は', 'を', 'に', 'へ', 'も', 'よ', 'か':
		after := trimNameSpace(rest[width:])
		if char == 'よ' || char == 'か' {
			particle := "り"
			if char == 'か' {
				particle = "ら"
			}
			if !bytes.HasPrefix(after, []byte(particle)) {
				return nameContinues
			}
			after = trimNameSpace(after[len(particle):])
		}
		if afterComma, found := bytes.CutPrefix(after, []byte("、")); found {
			after = trimNameSpace(afterComma)
		}
		if len(after) == 0 {
			return nameContinues
		}
		subject := char == 'は' || char == 'が' || char == 'も'
		if after[0] < utf8.RuneSelf {
			if subject && latinNamePredicate(after) {
				return nameLatinPredicate
			}
		} else if japanesePersonPredicate(char, after) || subject && japanesePredicateAfterObject(after) {
			return namePredicate
		}
	case 'で':
		if bytesHavePrefix(rest, "です", "でした", "でございます") {
			return nameCopula
		}
	}
	return nameContinues
}

func japanesePredicateAfterObject(text []byte) bool {
	const maxObjectRunes = 13
	for count, pos := 0, 0; pos < len(text); count++ {
		char, width := utf8.DecodeRune(text[pos:])
		pos += width
		if char == 'を' {
			return count > 0 && japanesePersonPredicate('が', trimNameSpace(text[pos:]))
		}
		if count == maxObjectRunes || char == 'は' || char == 'が' || char == 'に' || char == 'へ' || japaneseNameScript(char) == 0 {
			return false
		}
	}
	return false
}

func japanesePersonPredicate(particle rune, after []byte) bool {
	if len(after) < len("担当") {
		return false
	}
	prefix := after[:len("担当")]
	tail := after[len(prefix):]
	switch particle {
	case 'を':
		switch string(prefix) {
		case "紹介", "招待", "指名":
			return true
		case "同席":
			return bytes.HasPrefix(tail, []byte("者に"))
		}
		return false
	case 'に', 'へ', 'と':
		switch string(prefix) {
		case "確認", "連絡", "返信", "相談", "依頼", "案内", "訪問", "面談", "面接", "話し", "伝え", "尋ね",
			"聞い", "電話", "共有", "引継", "提出", "報告", "送信":
			return true
		case "打ち", "打合", "お願", "メー", "引き":
			return bytesHavePrefix(after, "打ち合わせ", "打合せ", "お願い", "メール", "引き継")
		}
		return false
	}
	var continuation string
	switch string(prefix) {
	case "担当", "承認", "確認", "対応", "連絡", "返信", "回答", "説明", "報告", "申請",
		"提出", "署名", "送信", "受領", "出席", "参加", "同席", "発言", "共有", "相談", "依頼", "承諾",
		"案内", "訪問", "面談", "面接", "引継", "承り", "話し", "言い", "伝え", "紹介", "電話":
	case "引き":
		continuation = "継"
	case "レビ":
		continuation = "ュー"
	case "メー":
		continuation = "ル"
	default:
		return false
	}
	tail, found := bytes.CutPrefix(tail, []byte(continuation))
	return found && !bytesHavePrefix(tail, "され", "済", "待ち", "不要", "可能", "でき", "が", "の", "に",
		"番号", "先", "名", "者", "会", "書", "一覧", "ログ", "機能", "項目")
}

func latinNamePredicate(text []byte) bool {
	word, after := leadingLowerWord(text)
	switch word {
	case "also", "then", "recently", "personally", "already":
		word, after = leadingLowerWord(after)
	}
	switch word {
	case "approved", "confirmed", "replied", "responded", "emailed", "signed", "attended", "asked",
		"said", "wrote", "called", "reviewed", "reported", "submitted", "requested", "verified", "agreed",
		"notified", "shared", "owns", "handles", "contacted", "attends", "reviews":
		return true
	case "joined", "sent", "scheduled", "presented", "completed", "received", "accepted", "declined":
		return bytesHavePrefix(after, "a ", "an ", "the ", "our ", "their ", "his ", "her ", "this ", "that ", "to ")
	case "will", "can", "should":
		next, _ := leadingLowerWord(after)
		switch next {
		case "contact", "review", "approve", "confirm", "reply", "attend", "sign", "call", "meet", "send", "share",
			"handle", "join", "present", "take", "provide", "follow", "reach", "notify", "prepare", "report":
			return true
		}
	case "is", "was":
		return bytesHavePrefix(after, "the contact", "the approver", "the reviewer", "the author", "the owner",
			"the assignee", "responsible for ", "in charge of ", "our contact ", "our manager ", "our reviewer ")
	}
	return false
}

func latinNameClauseBoundary(text []byte) bool {
	word, _ := leadingLowerWord(text)
	switch word {
	case "from", "in", "at", "about", "regarding", "and", "for", "is", "was", "were", "has", "had",
		"will", "can", "should", "would", "who", "whose":
		return true
	}
	return false
}

func leadingLowerWord(text []byte) (string, []byte) {
	end := 0
	for end < len(text) && end < 14 && text[end] >= 'a' && text[end] <= 'z' {
		end++
	}
	if end < len(text) && (asciiAlnum(text[end]) || text[end] == '_' || text[end] == '-' || text[end] == '@') {
		return "", nil
	}
	return string(text[:end]), trimNameSpace(text[end:])
}

func nameFollowingField(text []byte) bool {
	end := bytes.IndexAny(text[:min(42, len(text))], ":：=＝")
	if end <= 0 {
		return false
	}
	key := bytes.TrimRight(text[:end], nameFieldEnd)
	if bytes.ContainsAny(key, "。、,.!?！？;；\r\n") {
		return false
	}
	last, _ := utf8.DecodeLastRune(key)
	if japaneseNameScript(last) != 0 {
		switch string(key) {
		case "氏名", "名前", "お名前", "担当者", "担当", "連絡先", "住所", "電話", "電話番号", "メール",
			"生年月日", "所在地", "年齢", "部署", "所属", "承認者", "申請者", "患者名", "宛名":
			return true
		}
		return false
	}
	word, rest := latinLabelWord(key)
	if string(word.bytes()) == "number" {
		word, rest = latinLabelWord(rest)
	}
	switch string(word.bytes()) {
	case "email", "mail", "phone", "telephone", "mobile", "address", "age", "dob",
		"department", "company", "team", "title", "role":
		return len(bytes.TrimSpace(rest)) == 0
	}
	return len(bytes.TrimSpace(rest)) == 0 && nameFieldContext(key) != nameUnmarked
}

func startsSeparateEmail(text []byte) bool {
	text = text[:min(65, len(text))]
	end := bytes.IndexByte(text, '@')
	if end <= 0 {
		return false
	}
	for _, char := range text[:end] {
		if !asciiAlnum(char) && !strings.ContainsRune("._%+-'", rune(char)) {
			return false
		}
	}
	return true
}

package crash

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const pathPlaceholder = "[PATH]"

// pathLookahead bounds the search for the end of a quoted path or of an
// operating-system error. It exceeds PATH_MAX and keeps the scan linear.
const pathLookahead = 8 << 10

var (
	// pathStartRe matches the root of a path at the start of a string:
	// home and variable anchors, explicit relative roots, drive letters, UNC
	// shares and POSIX roots. The first group is an anchor that names no
	// user and is kept.
	pathStartRe = regexp.MustCompile(`^(?:(~|\$\{?[A-Za-z_]\w*\}?|%[A-Za-z_]\w*%)[\\/][^\s\\/"']|~[A-Za-z][\w.-]*[\\/][^\s\\/"']|\.\.?[\\/][\pL\pN_]|[A-Za-z]:[\\/]|\\{2,4}[^\\/\s"']+\\|//?[^/\s"':()])`)
	// frameRe is a whole source line of a goroutine dump, after PC offsets
	// were dropped.
	frameRe = regexp.MustCompile(`^(\s+)(\S.*\.(?:go|s|c|h|cc|cpp))(:[0-9]+)$`)
	// packagePathRe is a source path with no characters outside Go's import
	// path alphabet, so a free-text suffix is not taken for a package path.
	packagePathRe = regexp.MustCompile(`^[A-Za-z0-9_.!~@+\-]+(?:/[A-Za-z0-9_.!~@+\-]+)*$`)
	// moduleCacheRe finds a module@version directory below a module cache.
	moduleCacheRe = regexp.MustCompile(`/pkg/mod/([a-z0-9\-]+(?:\.[a-z0-9\-]+)+/[^@]*@v[0-9][^/]*/.+)$`)
	// pathOpRe matches the operation of fs.PathError, os.LinkError and
	// os.SyscallError style text directly before a path.
	pathOpRe = regexp.MustCompile(`(?i)(?:^|[^\pL\pN_])(?:open|openat|create|stat|lstat|read|write|close|mkdir|remove|unlink|unlinkat|rename|link|symlink|readlink|chmod|chown|chdir|truncate|readdirent|fork/exec|exec|CreateFile|GetFileAttributesEx|FindFirstFile) $`)
	// osErrorRe matches operating-system error text after "<path>: ".
	osErrorRe   = regexp.MustCompile(`(?i)^(?:no such file|permission denied|operation not permitted|is a directory|not a directory|file exists|file name too long|directory not empty|read-only file system|input/output error|access is denied|the system cannot find|the process cannot access)`)
	extensionRe = regexp.MustCompile(`\.[A-Za-z][A-Za-z0-9]{0,7}$`)
)

// closingQuotes maps an opening quotation mark to its closing one.
var closingQuotes = map[rune]string{'"': `"`, '\'': "'", '`': "`", '“': "”", '‘': "’", '「': "」", '『': "』"}

// pathSpan is one path in untrusted text. anchor is the kept root ("~",
// "$HOME") and is empty when the whole path must go.
type pathSpan struct {
	start, end int
	anchor     string
}

// findPaths locates absolute, anchored and explicitly relative paths.
//
// An unquoted path that contains whitespace has no unambiguous end. The scan
// extends over following words only on evidence: a closing quote, the
// "<op> <path>: <error>" shape, a later separator, or a file extension.
// When the evidence is ambiguous the longer span wins, which can hide a few
// harmless words but never keeps a trailing path component they contain.
func (r *Redactor) findPaths(s string) []pathSpan {
	var spans []pathSpan
	lineEnd := -1
	for i := 0; i < len(s); i++ {
		if !strings.ContainsRune(`/\~$%.`, rune(s[i])) && !(i+1 < len(s) && s[i+1] == ':') {
			continue
		}
		prev, _ := utf8.DecodeLastRuneInString(s[:i])
		if i > 0 && !pathBoundary(prev) {
			continue
		}
		if i > lineEnd {
			lineEnd = len(s)
			if n := strings.IndexAny(s[i:], "\r\n"); n >= 0 {
				lineEnd = i + n
			}
		}
		rest := s[i:lineEnd]
		m := pathStartRe.FindStringSubmatch(rest)
		if m == nil || (prev == ':' && i > 0 && strings.HasPrefix(rest, "//")) {
			continue
		}
		anchor, root := m[1], len(m[1])
		if known, length := r.knownPrefix(rest); length > 0 {
			anchor, root = known, length
		}
		end := i + pathEnd(s[:i], rest, root)
		spans = append(spans, pathSpan{i, end, anchor})
		i = end - 1
	}
	return spans
}

// pathBoundary reports whether a path can start after r. Characters that
// commonly join a relative path or an expression are excluded.
func pathBoundary(r rune) bool {
	return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(`_-./\~$%])}@+*`, r)
}

// knownPrefix returns the placeholder and length of the longest configured
// directory that is a whole-component prefix of path.
func (r *Redactor) knownPrefix(path string) (string, int) {
	placeholder, length := "", 0
	for dir, candidate := range r.Prefixes {
		if len(dir) <= length || len(dir) > len(path) ||
			strings.ReplaceAll(path[:len(dir)], `\`, "/") != strings.ReplaceAll(dir, `\`, "/") {
			continue
		}
		if next, _ := utf8.DecodeRuneInString(path[len(dir):]); len(path) > len(dir) &&
			(unicode.IsLetter(next) || unicode.IsDigit(next) || strings.ContainsRune("_-.@+~", next)) {
			continue
		}
		placeholder, length = candidate, len(dir)
	}
	return placeholder, length
}

// pathEnd returns the length of the path that starts rest, a single line.
// before is the text ahead of it; the first root bytes belong to the path.
func pathEnd(before, rest string, root int) int {
	near := rest[:min(len(rest), pathLookahead)]
	open, _ := utf8.DecodeLastRuneInString(before)
	if closing, ok := closingQuotes[open]; ok {
		for at := root; at < len(near); {
			n := strings.Index(near[at:], closing)
			if n < 0 {
				break
			}
			at += n
			next, _ := utf8.DecodeRuneInString(rest[at+len(closing):])
			if at+len(closing) == len(rest) || !unicode.IsLetter(next) && !unicode.IsDigit(next) {
				return at
			}
			at += len(closing)
		}
	}
	if colon := strings.Index(near[min(root, len(near)):], ": "); colon >= 0 {
		colon += root
		if osErrorRe.MatchString(rest[colon+2:]) ||
			pathOpRe.MatchString(before[max(0, len(before)-24):]) && !strings.Contains(rest[:colon], "; ") {
			return colon
		}
	}
	end := pathToken(rest, root)
	if end == len(rest) || rest[end] != ' ' {
		return end
	}
	// Look for evidence that the path continues after whitespace.
	complete := extensionRe.MatchString(rest[:end])
	for at := end; at < len(rest) && rest[at] == ' '; {
		if last := rest[at-1]; last == ';' || last == ',' || last == ':' {
			break
		}
		for at < len(rest) && rest[at] == ' ' {
			at++
		}
		word := rest[at:]
		if n := strings.IndexAny(word, " \t"); n >= 0 {
			word = word[:n]
		}
		if word == "" || strings.ContainsRune("[\"'`", rune(word[0])) || pathStartRe.MatchString(word) {
			break
		}
		at += len(word)
		trimmed := strings.TrimRight(word, ".,:;)]}>\"'")
		if strings.LastIndexAny(trimmed, `/\`) > 0 {
			end = at - len(word) + len(trimmed)
			complete = extensionRe.MatchString(trimmed)
		} else if name, _, _ := strings.Cut(trimmed, ":"); !complete && extensionRe.MatchString(name) {
			end = at - len(word) + len(name)
			complete = true
		}
	}
	return end
}

// pathToken returns the end of the whitespace-free path that starts rest.
// Quotes, colons and parentheses end it unless a separator or an extension
// follows in the same word.
func pathToken(rest string, root int) int {
	word := rest
	if n := strings.IndexAny(rest[root:], " \t\f\v\""); n >= 0 {
		word = rest[:root+n]
	}
	trimmed := strings.TrimRight(word, ".,:;)]}>'")
	at := max(root, strings.LastIndexAny(trimmed, `/\`)+1)
	for {
		n := strings.IndexAny(word[at:], "':()")
		if n < 0 {
			return len(word)
		}
		at += n
		if at < len(trimmed) && extensionRe.MatchString(trimmed[at+1:]) {
			return len(trimmed)
		}
		next, _ := utf8.DecodeRuneInString(word[at+1:])
		if word[at] != '\'' || !unicode.IsLetter(next) && !unicode.IsDigit(next) {
			return at
		}
		at++
	}
}

// rewriteKnownPaths normalizes stack frames and paths below a known
// directory. It runs before the address patterns, which could otherwise split
// the directory name. Frame suffixes are kept only when keepFrames is set and
// they name a source file of this module, a versioned module or the standard
// library; every other suffix may identify the user's files.
func (r *Redactor) rewriteKnownPaths(s string, keepFrames bool) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		if m := frameRe.FindStringSubmatch(line); m != nil && pathStartRe.MatchString(m[2]) {
			path := pathPlaceholder
			if source := r.packageSource(m[2]); keepFrames && source != "" {
				path = source
			}
			lines[i] = m[1] + path + m[3]
			continue
		}
		var out strings.Builder
		cursor := 0
		for _, span := range r.findPaths(line) {
			if span.anchor == "" {
				continue
			}
			out.WriteString(line[cursor:span.start])
			out.WriteString(span.anchor)
			if _, length := r.knownPrefix(line[span.start:span.end]); span.end-span.start > max(length, 1) {
				out.WriteString("/" + pathPlaceholder)
			}
			cursor = span.end
		}
		if cursor > 0 {
			lines[i] = out.String() + line[cursor:]
		}
	}
	return strings.Join(lines, "\n")
}

// packageSource returns the shareable form of a frame's absolute source path,
// or "" when it is not a recognizable package source.
func (r *Redactor) packageSource(path string) string {
	path = strings.ReplaceAll(path, `\`, "/")
	source, prefix := "", ""
	if i := strings.LastIndex(path, "/"+ModulePath); i >= 0 {
		source = path[i+1:]
	} else if m := moduleCacheRe.FindStringSubmatch(path); m != nil {
		source, prefix = m[1], "$GOMODCACHE/"
	} else {
		placeholder, length := r.knownPrefix(path)
		for _, name := range []string{"$GOMODCACHE", "$GOROOT"} {
			if placeholder == name {
				source, prefix = strings.TrimPrefix(path[length:], "/"), name+"/"
			} else if rest, ok := strings.CutPrefix(path, name+"/"); ok {
				source, prefix = rest, name+"/"
			}
		}
		if prefix == "$GOROOT/" && !strings.HasPrefix(source, "src/") ||
			prefix == "$GOMODCACHE/" && !strings.Contains(source, "@v") {
			return ""
		}
	}
	if !packagePathRe.MatchString(source) || strings.Contains("/"+source, "/../") {
		return ""
	}
	return prefix + source
}

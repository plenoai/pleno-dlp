package sequence

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
)

// Split is one named corpus of an audit, such as "train", "dev" or "test".
type Split struct {
	Name     string
	Examples []Example
}

// AuditLimits are the minimums every language must reach in every split.
type AuditLimits struct {
	// Negatives is the number of records without entities whose template
	// family occurs in no other split.
	Negatives int
	// Contexts is the number of distinct contexts for each of PERSON and ADDRESS.
	Contexts int
}

// Overlap counts the keys two splits share. Ratio divides Shared by the
// smaller of the two distinct key counts, or is zero when either is empty.
type Overlap struct {
	Shared int     `json:"shared"`
	Ratio  float64 `json:"ratio"`
}

type LanguageAudit struct {
	Records              int            `json:"records"`
	Negatives            int            `json:"negatives"`
	IndependentNegatives int            `json:"independent_negatives"`
	Entities             map[string]int `json:"entities"`
	Contexts             map[string]int `json:"contexts"`
}

type SplitAudit struct {
	Name      string                    `json:"name"`
	Records   int                       `json:"records"`
	Texts     int                       `json:"texts"`
	Templates int                       `json:"templates"`
	Families  int                       `json:"families"`
	Languages map[string]*LanguageAudit `json:"languages"`
}

type PairAudit struct {
	First     string             `json:"first"`
	Second    string             `json:"second"`
	Texts     Overlap            `json:"texts"`
	Templates Overlap            `json:"templates"`
	Families  Overlap            `json:"families"`
	Contexts  map[string]Overlap `json:"contexts"`
}

// AuditReport holds counts and fixed messages only, never corpus text.
// Encoding it as JSON is deterministic for a given input.
type AuditReport struct {
	Splits     []SplitAudit `json:"splits"`
	Overlaps   []PairAudit  `json:"overlaps"`
	Violations []string     `json:"violations"`
}

type digest [16]byte

type set map[digest]struct{}

func hash(text string) digest {
	sum := sha256.Sum256([]byte(text))
	return digest(sum[:16])
}

func japanese(char rune) bool {
	return unicode.In(char, unicode.Han, unicode.Hiragana, unicode.Katakana)
}

type profile struct {
	language string
	negative bool
	text     digest
	template digest
	family   digest
	labels   []string
	contexts []digest
}

// describe derives the audit keys of a validated example. The masked template
// replaces every entity with its label. The template family also lowercases
// letters, turns each digit run into one token and drops punctuation and
// spacing, keeping line breaks. A context is the label with up to two family
// tokens on each side of the entity within its line.
func describe(example Example) profile {
	result := profile{language: "en", negative: len(example.Entities) == 0, text: hash(example.Text)}
	if strings.ContainsFunc(example.Text, japanese) {
		result.language = "ja"
	}
	var masked strings.Builder
	var tokens []string
	var slots []int
	var word []rune
	digits := false
	flush := func() {
		if digits {
			tokens = append(tokens, "0")
		} else if len(word) > 0 {
			tokens = append(tokens, string(word))
		}
		word, digits = word[:0], false
	}
	pos, next := 0, 0
	for _, char := range example.Text {
		if next < len(example.Entities) && pos == example.Entities[next].Start {
			flush()
			marker := "\x00" + example.Entities[next].Label
			masked.WriteString(marker)
			slots = append(slots, len(tokens))
			tokens = append(tokens, marker)
			result.labels = append(result.labels, example.Entities[next].Label)
			next++
		}
		pos++
		if next > 0 && pos <= example.Entities[next-1].End {
			continue
		}
		masked.WriteRune(char)
		switch {
		case unicode.IsDigit(char):
			if !digits {
				flush()
				digits = true
			}
		case unicode.IsLetter(char) || unicode.IsMark(char):
			if digits {
				flush()
			}
			word = append(word, unicode.ToLower(char))
		case char == '\n':
			flush()
			if len(tokens) > 0 && tokens[len(tokens)-1] != "\n" {
				tokens = append(tokens, "\n")
			}
		default:
			flush()
		}
	}
	flush()
	if len(tokens) > 0 && tokens[len(tokens)-1] == "\n" {
		tokens = tokens[:len(tokens)-1]
	}
	result.template = hash(masked.String())
	result.family = hash(strings.Join(tokens, " "))
	for index, slot := range slots {
		first, last := slot, slot+1
		for first > 0 && slot-first < 2 && tokens[first-1] != "\n" {
			first--
		}
		for last < len(tokens) && last-slot <= 2 && tokens[last] != "\n" {
			last++
		}
		key := result.labels[index] + "\x01" + strings.Join(tokens[first:slot], " ") + "\x01" + strings.Join(tokens[slot+1:last], " ")
		result.contexts = append(result.contexts, hash(key))
	}
	return result
}

func overlap(first, second set) Overlap {
	if len(first) > len(second) {
		first, second = second, first
	}
	result := Overlap{}
	for key := range first {
		if _, ok := second[key]; ok {
			result.Shared++
		}
	}
	if len(first) > 0 {
		result.Ratio = float64(result.Shared) / float64(len(first))
	}
	return result
}

type splitKeys struct {
	texts, templates, families set
	negatives, contexts        map[string]set
}

func insert(sets map[string]set, name string, key digest) {
	if sets[name] == nil {
		sets[name] = set{}
	}
	sets[name][key] = struct{}{}
}

// Audit measures every split and reports the requirements it misses in
// Violations: splits must not share a text, a masked template or a template
// family, and every language found in any split must reach limits in each
// split. It returns an error only for invalid input.
func Audit(splits []Split, limits AuditLimits) (AuditReport, error) {
	report := AuditReport{Overlaps: []PairAudit{}, Violations: []string{}}
	if len(splits) == 0 || limits.Negatives < 0 || limits.Contexts < 0 {
		return report, errors.New("sequence: invalid audit parameters")
	}
	keys := make([]splitKeys, len(splits))
	languages := map[string]struct{}{}
	for index, split := range splits {
		current := splitKeys{set{}, set{}, set{}, map[string]set{}, map[string]set{}}
		audit := SplitAudit{Name: split.Name, Records: len(split.Examples), Languages: map[string]*LanguageAudit{}}
		for _, example := range split.Examples {
			if err := example.Validate(); err != nil {
				return report, err
			}
			item := describe(example)
			languages[item.language] = struct{}{}
			language := audit.Languages[item.language]
			if language == nil {
				language = &LanguageAudit{Entities: map[string]int{}, Contexts: map[string]int{}}
				audit.Languages[item.language] = language
			}
			language.Records++
			current.texts[item.text] = struct{}{}
			current.templates[item.template] = struct{}{}
			current.families[item.family] = struct{}{}
			if item.negative {
				language.Negatives++
				insert(current.negatives, item.language, item.family)
			}
			for slot, label := range item.labels {
				language.Entities[label]++
				insert(current.contexts, item.language+"/"+label, item.contexts[slot])
			}
		}
		audit.Texts, audit.Templates, audit.Families = len(current.texts), len(current.templates), len(current.families)
		keys[index] = current
		report.Splits = append(report.Splits, audit)
	}
	names := make([]string, 0, len(languages))
	for language := range languages {
		names = append(names, language)
	}
	slices.Sort(names)
	for first := range splits {
		for second := first + 1; second < len(splits); second++ {
			pair := PairAudit{
				First: splits[first].Name, Second: splits[second].Name, Contexts: map[string]Overlap{},
				Texts:     overlap(keys[first].texts, keys[second].texts),
				Templates: overlap(keys[first].templates, keys[second].templates),
				Families:  overlap(keys[first].families, keys[second].families),
			}
			for _, language := range names {
				for _, label := range labels[:2] {
					name := language + "/" + label
					pair.Contexts[name] = overlap(keys[first].contexts[name], keys[second].contexts[name])
				}
			}
			for _, level := range []struct {
				name   string
				shared int
			}{{"texts", pair.Texts.Shared}, {"masked templates", pair.Templates.Shared}, {"template families", pair.Families.Shared}} {
				if level.shared > 0 {
					report.Violations = append(report.Violations, fmt.Sprintf("%s and %s share %d %s", pair.First, pair.Second, level.shared, level.name))
				}
			}
			report.Overlaps = append(report.Overlaps, pair)
		}
	}
	for index := range splits {
		audit := &report.Splits[index]
		for _, language := range names {
			counts := audit.Languages[language]
			if counts == nil {
				counts = &LanguageAudit{Entities: map[string]int{}, Contexts: map[string]int{}}
				audit.Languages[language] = counts
			}
			for family := range keys[index].negatives[language] {
				shared := false
				for other := range splits {
					if _, ok := keys[other].families[family]; ok && other != index {
						shared = true
					}
				}
				if !shared {
					counts.IndependentNegatives++
				}
			}
			if counts.IndependentNegatives < limits.Negatives {
				report.Violations = append(report.Violations, fmt.Sprintf("%s %s has %d independent negatives, minimum %d", audit.Name, language, counts.IndependentNegatives, limits.Negatives))
			}
			for _, label := range labels {
				counts.Contexts[label] = len(keys[index].contexts[language+"/"+label])
			}
			for _, label := range labels[:2] {
				if counts.Contexts[label] < limits.Contexts {
					report.Violations = append(report.Violations, fmt.Sprintf("%s %s has %d %s contexts, minimum %d", audit.Name, language, counts.Contexts[label], label, limits.Contexts))
				}
			}
		}
	}
	return report, nil
}

// Partition assigns whole template families to "train", "dev" and "test", so
// the splits share no text, masked template or template family. Records
// repeating an earlier text are dropped and counted. Families are grouped by
// language and by whether they are negatives, ordered by digest within each
// group, and every tenth goes to test and the next to dev. Record order is
// kept and the result does not depend on a seed.
func Partition(examples []Example) ([]Split, int, error) {
	type group struct {
		family   digest
		japanese bool
		negative bool
	}
	seen := set{}
	groups := map[digest]*group{}
	kept := make([]int, 0, len(examples))
	families := make([]digest, 0, len(examples))
	for index, example := range examples {
		if err := example.Validate(); err != nil {
			return nil, 0, err
		}
		item := describe(example)
		if _, ok := seen[item.text]; ok {
			continue
		}
		seen[item.text] = struct{}{}
		kept = append(kept, index)
		families = append(families, item.family)
		if groups[item.family] == nil {
			groups[item.family] = &group{family: item.family, negative: item.negative}
		}
		groups[item.family].japanese = groups[item.family].japanese || item.language == "ja"
	}
	ordered := make([]*group, 0, len(groups))
	for _, item := range groups {
		ordered = append(ordered, item)
	}
	slices.SortFunc(ordered, func(first, second *group) int {
		return bytes.Compare(first.family[:], second.family[:])
	})
	target := make(map[digest]int, len(ordered))
	var position [4]int
	for _, item := range ordered {
		stratum := 0
		if item.japanese {
			stratum += 2
		}
		if item.negative {
			stratum++
		}
		switch position[stratum] % 10 {
		case 0:
			target[item.family] = 2
		case 1:
			target[item.family] = 1
		}
		position[stratum]++
	}
	splits := []Split{{Name: "train"}, {Name: "dev"}, {Name: "test"}}
	for slot, index := range kept {
		split := &splits[target[families[slot]]]
		split.Examples = append(split.Examples, examples[index])
	}
	return splits, len(examples) - len(kept), nil
}

package main

import (
	"fmt"
	"log"
	"maps"
	"os"
	"regexp"
	"strconv"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
	_ "github.com/plenoai/pleno-dlp/pkg/detectors/all"
)

const (
	readme   = "README.md"
	counts   = "docs/counts.md"
	coverage = "docs/verify-coverage.md"
	website  = "website/index.html"
)

func main() {
	all := detectors.All()
	verified, secrets := 0, 0
	for _, detector := range all {
		if _, ok := detector.(detectors.Verifier); ok {
			verified++
		}
		if kind := detector.Type(); kind != detectors.PIIAnonymize && kind != detectors.PIIOpenAIPF {
			secrets++
		}
	}

	original := make(map[string]string)
	for _, path := range []string{readme, counts, coverage, website} {
		data, err := os.ReadFile(path)
		if err != nil {
			log.Fatal(err)
		}
		original[path] = string(data)
	}
	updated := maps.Clone(original)
	if err := rewrite(updated, len(all), verified, secrets); err != nil {
		log.Fatal(err)
	}
	for path, text := range updated {
		if text == original[path] {
			continue
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			log.Fatal(err)
		}
	}
	fmt.Printf("total=%d verified=%d unverified=%d\n", len(all), verified, len(all)-verified)
}

func rewrite(docs map[string]string, total, verified, secrets int) error {
	unverified := total - verified
	gaps := len(regexp.MustCompile(`(?m)^type=\S+ class=c$`).FindAllString(docs[coverage], -1))
	byDesign := unverified - gaps
	if byDesign < 0 {
		return fmt.Errorf("%s: %d verification gaps exceed %d unverified detectors", coverage, gaps, unverified)
	}
	rules := []struct {
		path, pattern string
		values        []int
	}{
		{readme, `(?:^|\s|\[)(\d+) built-in detector types\b`, []int{total}},
		{counts, `\*\*Current value:\*\* (\d+) total \((\d+) verified, (\d+) unverified-by-design\)`, []int{total, verified, unverified}},
		{coverage, `Total = (\d+): (\d+) secret\b`, []int{total, secrets}},
		{coverage, `(?m)^## \(a\) Verify implemented — (\d+) detectors$`, []int{verified}},
		{coverage, `(?m)^## \(b\) Unverified-by-design — (\d+) detectors$`, []int{byDesign}},
		{coverage, `(?m)^total=(\d+)\na=(\d+)\nb=(\d+)\nc=(\d+)$`, []int{total, verified, byDesign, gaps}},
		{website, `(?:^|[>\s])(\d+) detector types, \d+ sources\b`, []int{total}},
		{website, `(?:^|[>\s])(\d+) of (\d+) detectors implement verification\b`, []int{verified, total}},
	}
	for _, rule := range rules {
		text := docs[rule.path]
		matches := regexp.MustCompile(rule.pattern).FindAllStringSubmatchIndex(text, -1)
		if len(matches) != 1 {
			return fmt.Errorf("%s: expected exactly one match for %q, got %d", rule.path, rule.pattern, len(matches))
		}
		for index := len(rule.values) - 1; index >= 0; index-- {
			start, end := matches[0][2*index+2], matches[0][2*index+3]
			text = text[:start] + strconv.Itoa(rule.values[index]) + text[end:]
		}
		docs[rule.path] = text
	}
	return nil
}

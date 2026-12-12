package ci

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

type benchmarkResult struct {
	suite  string
	counts []string
	scores []string
}

const benchmarkSecretsSuite, benchmarkPIISuite = "secrets", "pii"

func TestBenchmarkSite(t *testing.T) {
	root := dogfoodRoot(t)
	read := func(t *testing.T, path string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, "website", path))
		if err != nil {
			t.Fatal(err)
		}
		source := string(data)
		if strings.Contains(source, "@@") {
			t.Errorf("website/%s contains an unresolved @@ token", path)
		}
		return source
	}
	records, err := csv.NewReader(strings.NewReader(read(t, "benchmark/results.csv"))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) == 0 || !slices.Equal(records[0], []string{"suite", "tool", "version", "tp", "fp", "fn", "tn"}) {
		t.Fatal("unexpected benchmark/results.csv header")
	}
	toolSuites := map[string]string{
		"pleno": benchmarkSecretsSuite, "trufflehog": benchmarkSecretsSuite, "kingfisher": benchmarkSecretsSuite,
		"betterleaks": benchmarkSecretsSuite, "gitleaks": benchmarkSecretsSuite,
		"builtin": benchmarkPIISuite, "opf": benchmarkPIISuite,
	}
	suiteSizes := map[string]int{benchmarkSecretsSuite: 60, benchmarkPIISuite: 576}
	results := make(map[string]benchmarkResult)
	for _, record := range records[1:] {
		suite, tool := record[0], record[1]
		if toolSuites[tool] == "" || toolSuites[tool] != suite || results[tool].suite != "" || strings.TrimSpace(record[2]) == "" {
			t.Fatalf("unexpected suite, tool, or version in benchmark/results.csv: %q", record)
		}
		size := suiteSizes[suite]
		var counts [4]int
		var cells [4]string
		for index, raw := range record[3:] {
			count, err := strconv.Atoi(raw)
			if err != nil || count < 0 || count > size {
				t.Fatalf("%s/%s %s count %q is outside 0–%d", suite, tool, records[0][index+3], raw, size)
			}
			counts[index] = count
			cells[index] = strconv.Itoa(count)
		}
		tp, fp, fn, tn := counts[0], counts[1], counts[2], counts[3]
		if tp+fn != size || fp+tn != size {
			t.Fatalf("%s/%s has %d positive and %d negative documents, want %d each", suite, tool, tp+fn, fp+tn, size)
		}
		results[tool] = benchmarkResult{suite, cells[:], []string{
			benchmarkPercent(2*tp, 2*tp+fp+fn), benchmarkPercent(tp, tp+fp), benchmarkPercent(tp, tp+fn),
		}}
	}
	for tool, suite := range toolSuites {
		if results[tool].suite == "" {
			t.Errorf("benchmark/results.csv is missing %s/%s", suite, tool)
		}
	}
	for suite, size := range suiteSizes {
		path := "benchmark/" + suite + ".csv"
		checkBenchmarkDecisions(t, read(t, path), suite, size, results)
	}
	for _, path := range []string{"index.html", "ja/index.html", "benchmark/index.html", "ja/benchmark/index.html"} {
		t.Run(path, func(t *testing.T) {
			checkBenchmarkPage(t, read(t, path), results, strings.Contains(path, "benchmark/"))
		})
	}
}

func checkBenchmarkDecisions(t *testing.T, source, suite string, size int, results map[string]benchmarkResult) {
	t.Helper()
	rows, err := csv.NewReader(strings.NewReader(source)).ReadAll()
	if err != nil || len(rows) != 2*size+1 || len(rows[0]) < 6 || rows[0][0] != "id" || rows[0][4] != "expected" {
		t.Fatalf("invalid %s decision file: %d rows, error: %v", suite, len(rows), err)
	}
	seen := make(map[string]bool)
	for _, row := range rows[1:] {
		if row[0] == "" || seen[row[0]] {
			t.Fatalf("missing or duplicate %s input ID %q", suite, row[0])
		}
		seen[row[0]] = true
		for _, flag := range row[4:] {
			if flag != "0" && flag != "1" {
				t.Fatalf("invalid decision for %s input %q", suite, row[0])
			}
		}
	}
	columns := rows[0][5:]
	for tool, result := range results {
		if result.suite != suite {
			continue
		}
		column := slices.Index(columns, tool)
		if column == -1 {
			t.Fatalf("missing %s decisions for %s", suite, tool)
		}
		var counts [4]int
		for _, row := range rows[1:] {
			switch row[4] + row[5+column] {
			case "11":
				counts[0]++
			case "01":
				counts[1]++
			case "10":
				counts[2]++
			case "00":
				counts[3]++
			}
		}
		for index, count := range counts {
			if strconv.Itoa(count) != result.counts[index] {
				t.Errorf("%s/%s decisions give %v, want %v", suite, tool, counts, result.counts)
				break
			}
		}
	}
}

func benchmarkPercent(numerator, denominator int) string {
	if denominator == 0 {
		return "0.00%"
	}
	return fmt.Sprintf("%.2f%%", 100*float64(numerator)/float64(denominator))
}

func checkBenchmarkPage(t *testing.T, source string, results map[string]benchmarkResult, counts bool) {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(source))
	if err != nil {
		t.Fatal(err)
	}
	labels := map[string]string{"secret-title": benchmarkSecretsSuite, "pii-title": benchmarkPIISuite}
	if counts {
		labels = map[string]string{benchmarkSecretsSuite: benchmarkSecretsSuite, benchmarkPIISuite: benchmarkPIISuite}
	}
	seen := make(map[string]bool)
	for table := range doc.Descendants() {
		suite := labels[benchmarkAttribute(table, "aria-labelledby")]
		if table.Data != "table" || suite == "" {
			continue
		}
		for row := range table.Descendants() {
			if row.Data != "tr" {
				continue
			}
			tool := benchmarkAttribute(row, "data-result")
			var cells []string
			var meters []*html.Node
			for cell := range row.ChildNodes() {
				if cell.Data != "td" {
					continue
				}
				var content strings.Builder
				for node := range cell.Descendants() {
					if node.Type == html.TextNode {
						content.WriteString(node.Data)
					}
					if node.Type == html.ElementNode && node.Data == "meter" {
						meters = append(meters, node)
					}
				}
				cells = append(cells, strings.TrimSpace(content.String()))
			}
			if tool == "" && len(cells) == 0 {
				continue
			}
			result := results[tool]
			if result.suite != suite || seen[tool] {
				t.Errorf("unexpected or duplicate %s row data-result=%q", suite, tool)
				continue
			}
			seen[tool] = true
			want := result.scores
			if counts {
				want = result.counts
			} else if len(meters) != 1 || !benchmarkMeterMatches(meters[0], want[0]) {
				t.Errorf("%s/%s must have one F1 meter with bounds 0 and 100 and value %s", suite, tool, strings.TrimSuffix(want[0], "%"))
			}
			if !slices.Equal(cells, want) {
				t.Errorf("%s/%s cells = %q, want %q", suite, tool, cells, want)
			}
		}
	}
	for tool, result := range results {
		if !seen[tool] {
			t.Errorf("missing %s/%s row", result.suite, tool)
		}
	}
}

func benchmarkAttribute(node *html.Node, name string) string {
	for _, attribute := range node.Attr {
		if attribute.Key == name {
			return attribute.Val
		}
	}
	return ""
}

func benchmarkMeterMatches(meter *html.Node, score string) bool {
	value, err := strconv.ParseFloat(benchmarkAttribute(meter, "value"), 64)
	want, _ := strconv.ParseFloat(strings.TrimSuffix(score, "%"), 64)
	return err == nil && value == want && benchmarkAttribute(meter, "min") == "0" && benchmarkAttribute(meter, "max") == "100"
}

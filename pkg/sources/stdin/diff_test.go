package stdin

import (
	"strings"
	"testing"

	"github.com/plenoai/pleno-dlp/pkg/sources"
)

func TestParseDiff_MapsAddedLinesToFiles(t *testing.T) {
	diff := "diff --git a/config.go b/config.go\n" +
		"index abc..def 100644\n" +
		"--- a/config.go\n" +
		"+++ b/config.go\n" +
		"@@ -1,3 +1,4 @@\n" +
		" package main\n" +
		"+aws_access_key=AKIA1234567890ABCDEF\n" +
		"-old_key=AKIAIOSFODNN7EXAMPLE\n" +
		" // context line\n" +
		"diff --git a/sub/second.go b/sub/second.go\n" +
		"--- a/sub/second.go\n" +
		"+++ b/sub/second.go\n" +
		"@@ -10,2 +10,2 @@\n" +
		" keep\n" +
		"+secret=SECOND\n"
	buf, locs := ParseDiff([]byte(diff))
	want := "+++ b/config.go\naws_access_key=AKIA1234567890ABCDEF\n+++ b/sub/second.go\nsecret=SECOND\n"
	if string(buf) != want {
		t.Fatalf("buffer mismatch:\n got %q\nwant %q", buf, want)
	}
	m := LocationMap(locs)
	if got := m[2]; got != (sources.LineLocation{Path: "config.go", Line: 2}) {
		t.Errorf("line 2 = %+v, want {config.go 2}", got)
	}
	if got := m[4]; got != (sources.LineLocation{Path: "sub/second.go", Line: 11}) {
		t.Errorf("line 4 = %+v, want {sub/second.go 11}", got)
	}
	if got := m[1]; got != (sources.LineLocation{Path: "config.go"}) {
		t.Errorf("header line 1 = %+v, want {config.go 0}", got)
	}
}

func TestParseDiff_NoAdditions(t *testing.T) {
	if buf, locs := ParseDiff(nil); buf != nil || locs != nil {
		t.Errorf("empty diff: got %q, %v", buf, locs)
	}
	diff := "diff --git a/foo.go b/foo.go\n--- a/foo.go\n+++ b/foo.go\n@@ -1,2 +1,1 @@\n unchanged\n-removed line\n"
	if buf, locs := ParseDiff([]byte(diff)); buf != nil || locs != nil {
		t.Errorf("diff with no additions: got %q, %v", buf, locs)
	}
}

func TestDiffFilePath(t *testing.T) {
	cases := map[string]string{
		`"b/a b.go"` + "\t2026-10-30 00:00:00 +0000": "a b.go",
		`"b/a\"b.go"` + "\tstamp":                    `a"b.go`,
		`"b/tab\tname.go"` + "\tstamp":               "tab\tname.go",
		"b/config.go":                                "config.go",
		"b/sub/dir/file.go\tstamp":                   "sub/dir/file.go",
		`"b/a b/c.go"`:                               "a b/c.go",
		`"b/tab\tname.go"`:                           "tab\tname.go",
		"/dev/null":                                  "",
		"":                                           "",
	}
	for in, want := range cases {
		if got := diffFilePath(in); got != want {
			t.Errorf("diffFilePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseDiffOffsets(t *testing.T) {
	header := "diff --git a/a b/a\n--- a/a\n+++ b/a\n"
	for name, diff := range map[string]string{
		"hunks":            header + "@@ -1,2 +1,2 @@\n 文脈\n-old\n+鍵=one\n+\n@@ -9 +9 @@\n+++two\r\n",
		"no final newline": header + "@@ -0,0 +1 @@\n+last",
		"empty last line":  header + "@@ -0,0 +1,2 @@\n+x\n+",
	} {
		t.Run(name, func(t *testing.T) {
			buf, _, offsets := parseDiff([]byte(diff))
			for i, b := range buf {
				start, end := offsets.Span(i, i+1)
				if start < 0 || end != start+1 || end > len(diff) {
					t.Fatalf("byte %d maps to [%d, %d) of %d", i, start, end, len(diff))
				}
				// Only the newline added to an unterminated diff has no
				// counterpart; it maps to the diff's last byte.
				if diff[start] != b && (i != len(buf)-1 || end != len(diff)) {
					t.Errorf("byte %d is %q, input %d is %q", i, b, start, diff[start])
				}
			}
		})
	}

	diff := header + "@@ -1,2 +1,2 @@\n+one\n-gone\n+two\n"
	buf, _, offsets := parseDiff([]byte(diff))
	start, end := offsets.Span(strings.Index(string(buf), "one"), strings.Index(string(buf), "two")+3)
	if got := diff[start:end]; got != "one\n-gone\n+two" {
		t.Errorf("multi-line span = %q", got)
	}
	if start, end := sources.OffsetMap(nil).Span(3, 7); start != 3 || end != 7 {
		t.Errorf("nil map = [%d, %d), want [3, 7)", start, end)
	}
}

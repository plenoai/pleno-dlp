package cmd

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

type diffSpanRecord struct {
	Start        *int   `json:"start"`
	End          *int   `json:"end"`
	SuppressedBy string `json:"suppressed_by"`
	Source       struct {
		Metadata struct {
			Path string `json:"path"`
			Line int    `json:"line"`
		} `json:"metadata"`
	} `json:"source"`
}

func scanDiffSpans(t *testing.T, patch string, exitCode int, args ...string) []diffSpanRecord {
	t.Helper()
	output := runOfflineScan(t, patch, exitCode, append([]string{"stdin", "--diff", "--format=json", "--concurrency=1"}, args...)...)
	var records []diffSpanRecord
	if err := json.Unmarshal(output, &records); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	for _, r := range records {
		if r.Start == nil || r.End == nil || *r.Start < 0 || *r.End > len(patch) || *r.Start >= *r.End {
			t.Fatalf("span outside the %d-byte patch: %s", len(patch), output)
		}
	}
	return records
}

// diffHeader renders the file header git writes before the first hunk.
func diffHeader(path string) string {
	return fmt.Sprintf("diff --git a/%[1]s b/%[1]s\nindex 1111111..2222222 100644\n--- a/%[1]s\n+++ b/%[1]s\n", path)
}

// start and end index the patch piped to `scan stdin --diff`. The reduced
// buffer the detectors see, including the "+++" line it keeps, never shows.
func TestScanStdinDiffSpansIndexPatch(t *testing.T) {
	const key = fixtureAWSKey
	long := strings.Repeat("deeply/nested/", 12) + "leak.env"
	// lead is the unique patch text in front of the key.
	type finding struct {
		path string
		line int
		lead string
	}
	cases := []struct {
		name, patch string
		want        []finding
	}{
		{"short filename", diffHeader("a") + "@@ -0,0 +1 @@\n+one=" + key + "\n", []finding{{"a", 1, "+one="}}},
		{"long filename", diffHeader(long) + "@@ -0,0 +1 @@\n+one=" + key + "\n", []finding{{long, 1, "+one="}}},
		{
			"hunks, context and deleted lines",
			diffHeader("a.env") +
				"@@ -1,3 +1,3 @@ section\n context=" + key + "\n-deleted=" + key + "\n+one=" + key + "\n tail\n" +
				"@@ -40,2 +40,3 @@ context " + key + "\n keep\n+plain=1\n+two=" + key + "\n",
			[]finding{{"a.env", 2, "+one="}, {"a.env", 42, "+two="}},
		},
		{
			"UTF-8 prefixes",
			diffHeader("a.env") + "@@ -1 +1,3 @@\n 文脈の行\n+説明=日本語🔑\n+鍵🔑=" + key + "\n",
			[]finding{{"a.env", 3, "+鍵🔑="}},
		},
		{
			"repeated lines across files",
			diffHeader("a.env") + "@@ -0,0 +1,2 @@\n+one=" + key + "\n+two=" + key + "\n" +
				diffHeader("b.env") + "@@ -7,0 +8,2 @@\n+pad\n+three=" + key + "\n",
			[]finding{{"a.env", 1, "+one="}, {"a.env", 2, "+two="}, {"b.env", 9, "+three="}},
		},
		{
			"added line that looks like a header",
			diffHeader("a.env") + "@@ -0,0 +1 @@\n+++ b/" + key + "\n",
			[]finding{{"a.env", 1, "@@\n+++ b/"}},
		},
		{"CRLF", diffHeader("a.env") + "@@ -0,0 +1,2 @@\n+pad\r\n+one=" + key + "\r\n", []finding{{"a.env", 2, "+one="}}},
		{"no final newline", diffHeader("a.env") + "@@ -0,0 +1 @@\n+one=" + key, []finding{{"a.env", 1, "+one="}}},
		{"no newline marker", diffHeader("a.env") + "@@ -1 +1 @@\n-old\n\\ No newline at end of file\n+one=" + key + "\n\\ No newline at end of file\n", []finding{{"a.env", 1, "+one="}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			records := scanDiffSpans(t, tc.patch, 1, "--include-detectors=AWS")
			if len(records) != len(tc.want) {
				t.Fatalf("got %d findings, want %d: %+v", len(records), len(tc.want), records)
			}
			for i, w := range tc.want {
				r := records[i]
				start := strings.Index(tc.patch, w.lead+key) + len(w.lead)
				if *r.Start != start || *r.End != start+len(key) || tc.patch[*r.Start:*r.End] != key {
					t.Errorf("finding %d spans [%d, %d), want [%d, %d)", i, *r.Start, *r.End, start, start+len(key))
				}
				if md := r.Source.Metadata; md.Path != w.path || md.Line != w.line {
					t.Errorf("finding %d at %s:%d, want %s:%d", i, md.Path, md.Line, w.path, w.line)
				}
			}
		})
	}
}

// Keys that are only in context, deleted or header lines are not findings.
func TestScanStdinDiffIgnoresUnaddedKeys(t *testing.T) {
	patch := diffHeader("a.env") + "@@ -1,2 +1,2 @@ " + fixtureAWSKey + "\n context=" + fixtureAWSKey + "\n-old=" + fixtureAWSKey + "\n+new=1\n"
	if records := scanDiffSpans(t, patch, 0, "--include-detectors=AWS"); len(records) != 0 {
		t.Fatalf("findings outside added lines: %+v", records)
	}
}

// The inline pragma is judged on the occurrence's own added line, and the
// audit output reports the same patch offsets.
func TestScanStdinDiffSpansWithInlineAudit(t *testing.T) {
	patch := diffHeader("a.env") + "@@ -1 +1,3 @@\n keep\n" +
		"+one=" + fixtureAWSKey + " # pleno-dlp:allow\n+two=" + fixtureAWSKey + "\n"
	first := strings.Index(patch, "+one=") + len("+one=")
	second := strings.Index(patch, "+two=") + len("+two=")
	for _, tc := range []struct {
		name string
		args []string
		want map[int]string // start -> suppressed_by
	}{
		{"honored", nil, map[int]string{second: ""}},
		{"shown", []string{"--show-suppressed"}, map[int]string{first: "inline-allow", second: ""}},
		{"audited", []string{"--no-inline-allow"}, map[int]string{first: "", second: ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			records := scanDiffSpans(t, patch, 1, append(tc.args, "--include-detectors=AWS")...)
			if len(records) != len(tc.want) {
				t.Fatalf("got %d findings, want %d", len(records), len(tc.want))
			}
			for _, r := range records {
				if by, ok := tc.want[*r.Start]; !ok || by != r.SuppressedBy {
					t.Errorf("start %d suppressed_by %q, want %v", *r.Start, r.SuppressedBy, tc.want)
				}
			}
		})
	}
}

// A decoded finding spans its encoded text, a multi-line one spans its first
// to last byte in the patch, and builtin PII follows the same rule.
func TestScanStdinDiffSpansOfOtherMatches(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("aws_access_key=" + fixtureAWSKey))
	pemLines := []string{"-----BEGIN RSA PRIVATE KEY-----"}
	for i := range 6 {
		pemLines = append(pemLines, strings.Repeat(string(rune('A'+i))+"b3x", 16))
	}
	pemLines = append(pemLines, "-----END RSA PRIVATE KEY-----")
	pemPatch := strings.Join(pemLines, "\n+")

	for _, tc := range []struct {
		name, line, want string
		args             []string
		contains         bool // the span may be narrower than want
	}{
		{"base64", "blob: " + encoded, encoded, []string{"--include-detectors=AWS"}, true},
		{"private key", pemPatch, pemPatch, []string{"--include-detectors=PrivateKeyPEM"}, false},
		{"builtin PII", "連絡先🔑 mli+prod@example.test", "mli+prod@example.test", []string{"--pii-engine=builtin", "--include-detectors=PIIAnonymize"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			patch := diffHeader("dir/a.txt") + "@@ -4,2 +4,9 @@\n 文脈\n-gone\n+" + tc.line + "\n tail\n"
			records := scanDiffSpans(t, patch, 1, tc.args...)
			if len(records) != 1 {
				t.Fatalf("got %d findings, want 1: %+v", len(records), records)
			}
			r := records[0]
			start := strings.Index(patch, tc.want)
			end := start + len(tc.want)
			if tc.contains && (*r.Start < start || *r.End > end) || !tc.contains && (*r.Start != start || *r.End != end) {
				t.Errorf("span [%d, %d), want [%d, %d)", *r.Start, *r.End, start, end)
			}
			if tc.contains {
				// base64 maps in 4-character groups, so the span decodes on its own.
				text, err := base64.StdEncoding.DecodeString(patch[*r.Start:*r.End])
				if err != nil || !strings.Contains(string(text), fixtureAWSKey) {
					t.Errorf("span decodes to %q, %v", text, err)
				}
			}
			if md := r.Source.Metadata; md.Path != "dir/a.txt" || md.Line != 5 {
				t.Errorf("location %s:%d, want dir/a.txt:5", md.Path, md.Line)
			}
		})
	}
}

// Without --diff the patch is plain text and offsets already index it.
func TestScanStdinPlainPatchSpans(t *testing.T) {
	patch := diffHeader("a.env") + "@@ -1 +1 @@\n-old=" + fixtureAWSKey + "\n+new=1\n"
	output := runOfflineScan(t, patch, 1, "stdin", "--format=json", "--include-detectors=AWS")
	var records []diffSpanRecord
	if err := json.Unmarshal(output, &records); err != nil || len(records) != 1 {
		t.Fatalf("%v: %s", err, output)
	}
	want := []int{strings.Index(patch, fixtureAWSKey), strings.Index(patch, fixtureAWSKey) + len(fixtureAWSKey)}
	if got := []int{*records[0].Start, *records[0].End}; !slices.Equal(got, want) {
		t.Fatalf("span %v, want %v", got, want)
	}
}

package main

import (
	"maps"
	"strings"
	"testing"
)

func documents() map[string]string {
	return map[string]string{
		readme: "Pleno DLP registers [9 built-in detector types](docs/counts.md).",
		counts: "**Current value:** 9 total (8 verified, 1 unverified-by-design).\n**Current value:** 32 wired sources.",
		coverage: "Total = 9: 7 secret detectors\n## (a) Verify implemented — 8 detectors\n" +
			"## (b) Unverified-by-design — 1 detectors\n```coverage-machine\ntotal=9\na=8\nb=1\nc=0\ntype=Example class=c\n```",
		website: `<meta name="description" content="Scan and verify."><p>9 detector types, 32 sources.</p><p>8 of 9 detectors implement verification.</p>`,
	}
}

func TestRewrite(t *testing.T) {
	docs := documents()
	want := map[string]string{
		readme: "Pleno DLP registers [123 built-in detector types](docs/counts.md).",
		counts: "**Current value:** 123 total (100 verified, 23 unverified-by-design).\n**Current value:** 32 wired sources.",
		coverage: "Total = 123: 121 secret detectors\n## (a) Verify implemented — 100 detectors\n" +
			"## (b) Unverified-by-design — 22 detectors\n```coverage-machine\ntotal=123\na=100\nb=22\nc=1\ntype=Example class=c\n```",
		website: `<meta name="description" content="Scan and verify."><p>123 detector types, 32 sources.</p><p>100 of 123 detectors implement verification.</p>`,
	}
	for range 2 {
		if err := rewrite(docs, 123, 100, 121); err != nil {
			t.Fatal(err)
		}
		if !maps.Equal(docs, want) {
			t.Fatalf("got %q, want %q", docs, want)
		}
	}
}

func TestRewriteRejectsUnexpectedCopy(t *testing.T) {
	original := documents()[website]
	for _, text := range []string{
		"9 detector types, 32 sources. 8 of 9 detectors check the provider.",
		strings.Replace(original, "9 detector types", "1,009 detector types", 1),
		strings.Repeat(original, 2),
	} {
		docs := documents()
		docs[website] = text
		if err := rewrite(docs, 123, 100, 121); err == nil || !strings.Contains(err.Error(), website) {
			t.Fatalf("expected a website error for %q, got %v", text, err)
		}
	}
}

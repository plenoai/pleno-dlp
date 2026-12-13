package ci

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestWebsiteHeroBundle rejects a website/hero.js that was not rebuilt after
// its inputs changed. website-src/build.mjs stamps the bundle with a digest
// of the source and the lockfile; this recomputes it without needing Node.
func TestWebsiteHeroBundle(t *testing.T) {
	root := dogfoodRoot(t)
	digest := sha256.New()
	for _, name := range []string{"hero.js", "bun.lock"} {
		data, err := os.ReadFile(filepath.Join(root, "website-src", name))
		if err != nil {
			t.Fatal(err)
		}
		digest.Write(data)
	}
	bundle, err := os.ReadFile(filepath.Join(root, "website", "hero.js"))
	if err != nil {
		t.Fatalf("website/hero.js is missing; run `bun install --frozen-lockfile --ignore-scripts && bun run build` in website-src: %v", err)
	}
	head := string(bundle[:min(len(bundle), 1024)])
	want := "inputs-sha256: " + hex.EncodeToString(digest.Sum(nil))
	if !strings.Contains(head, want) {
		t.Errorf("website/hero.js is stale; rebuild it in website-src (want banner %q)", want)
	}
}

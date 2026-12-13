package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestPlaygroundScannerBuildsForWasm keeps the browser playground buildable:
// a dependency that does not compile for js/wasm would otherwise surface only
// when the website deploy fails.
func TestPlaygroundScannerBuildsForWasm(t *testing.T) {
	if testing.Short() {
		t.Skip("cross-compiles the scanner")
	}
	root := dogfoodRoot(t)
	cmd := exec.Command("go", "build", "-o", filepath.Join(t.TempDir(), "pleno-dlp.wasm"), "./cmd/pleno-dlp-wasm")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("js/wasm build failed: %v\n%s", err, out)
	}
}

// TestPlaygroundPagesStayLocal pins the promise the page makes to visitors:
// its CSP allows scripts, workers, and connections to this origin only.
func TestPlaygroundPagesStayLocal(t *testing.T) {
	root := dogfoodRoot(t)
	for _, path := range []string{"playground/index.html", "ja/playground/index.html"} {
		data, err := os.ReadFile(filepath.Join(root, "website", path))
		if err != nil {
			t.Fatal(err)
		}
		page := string(data)
		for _, directive := range []string{
			"default-src 'none'",
			"script-src 'self' 'wasm-unsafe-eval';",
			"worker-src 'self';",
			"connect-src 'self';",
		} {
			if !strings.Contains(page, directive) {
				t.Errorf("website/%s CSP lacks %q", path, directive)
			}
		}
		if strings.Contains(page, "http://") || strings.Contains(page, "unsafe-inline") {
			t.Errorf("website/%s weakens the CSP or links over http", path)
		}
	}
}

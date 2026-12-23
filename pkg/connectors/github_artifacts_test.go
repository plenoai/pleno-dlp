package connectors

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	ggcrregistry "github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/plenoai/pleno-dlp/pkg/engine"
	"github.com/plenoai/pleno-dlp/pkg/sources"
)

type collected struct {
	mu   sync.Mutex
	data []string
	meta []sources.Metadata
}

func (c *collected) emit(data []byte, meta sources.Metadata) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data = append(c.data, string(data))
	c.meta = append(c.meta, meta)
	return nil
}

func (c *collected) find(text string) []sources.Metadata {
	var out []sources.Metadata
	for i, d := range c.data {
		if strings.Contains(d, text) {
			out = append(out, c.meta[i])
		}
	}
	return out
}

func pushImage(t *testing.T, ref, body string) string {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "app/.env", Mode: 0o600, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(tw, body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(buf.Bytes())), nil })
	if err != nil {
		t.Fatal(err)
	}
	img, err := mutate.AppendLayers(empty.Image, layer)
	if err != nil {
		t.Fatal(err)
	}
	r, err := name.ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(r, img); err != nil {
		t.Fatal(err)
	}
	digest, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return digest.String()
}

func TestScanGitHubPackages(t *testing.T) {
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:[REDACTED]"))
	inner := ggcrregistry.New(ggcrregistry.Logger(log.New(io.Discard, "", 0)))
	var guard bool
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if guard && r.Header.Get("Authorization") != want {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		inner.ServeHTTP(w, r)
	}))
	defer reg.Close()
	host := strings.TrimPrefix(reg.URL, "http://")
	linked := pushImage(t, host+"/acme/nested/app:1", "marker-linked")
	unlinked := pushImage(t, host+"/acme/orphan:1", "marker-unlinked")
	guard = true

	forbidden := false
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if forbidden {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.EscapedPath() {
		case "/users/acme":
			_, _ = io.WriteString(w, `{"type":"Organization"}`)
		case "/orgs/acme/packages":
			_, _ = io.WriteString(w, `[{"name":"nested/app","repository":{"name":"app","owner":{"login":"acme"}}},{"name":"orphan"}]`)
		case "/orgs/acme/packages/container/nested%2Fapp/versions":
			fmt.Fprintf(w, `[{"name":%q}]`, linked)
		case "/orgs/acme/packages/container/orphan/versions":
			fmt.Fprintf(w, `[{"name":%q}]`, unlinked)
		default:
			t.Errorf("unexpected request %s", r.URL.EscapedPath())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer api.Close()

	scan := func(extra Config) (*collected, Config, error) {
		cfg := Config{"api_base": api.URL, "container_registry": host, "include_packages": "true", "skip_history": "true"}
		for k, v := range extra {
			cfg[k] = v
		}
		got := &collected{}
		err := scanGitHubPackages(t.Context(), cfg, staticGitHubToken("[REDACTED]"), api.URL, got.emit)
		return got, cfg, err
	}

	got, cfg, err := scan(Config{"org": "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if m := got.find("marker-linked"); len(m) != 1 || m[0].DockerImage.Image != host+"/acme/nested/app@"+linked {
		t.Errorf("linked package metadata = %+v", m)
	}
	if len(got.find("marker-unlinked")) != 1 {
		t.Error("an org scan must include packages without a repository")
	}

	again, _, err := scan(Config{"org": "acme", configKeyIncrementalPreviousState: cfg[configKeyIncrementalNextState]})
	if err != nil {
		t.Fatal(err)
	}
	if len(again.find("marker-")) != 0 {
		t.Error("layers in the previous state must be skipped")
	}

	binary, _, err := scan(Config{"org": "acme", "include_package_binaries": "true", configKeyIncrementalPreviousState: cfg[configKeyIncrementalNextState]})
	if err != nil {
		t.Fatal(err)
	}
	if len(binary.find("marker-linked")) != 1 {
		t.Error("a binary scan must not reuse the state of a scan without binaries")
	}

	for _, scope := range []Config{{"repo": "acme/app"}, {"org": "acme", "include_repo_globs": "acme/a*"}} {
		got, _, err := scan(scope)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.find("marker-linked")) != 1 || len(got.find("marker-unlinked")) != 0 {
			t.Errorf("%v: repository scope not applied", scope)
		}
	}

	forbidden = true
	_, _, err = scan(Config{"org": "acme"})
	var gap *engine.DegradedError
	if !errors.As(err, &gap) || !strings.Contains(gap.Failures[0].Err.Error(), "read:packages") {
		t.Errorf("403 must be a gap that names the scope, got %v", err)
	}
}

func TestScanGitHubReleases(t *testing.T) {
	var storageAuth []string
	var mu sync.Mutex
	storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		storageAuth = append(storageAuth, r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = io.WriteString(w, "marker-asset")
	}))
	defer storage.Close()
	var api *httptest.Server
	api = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/app":
			_, _ = io.WriteString(w, `{"name":"app","owner":{"login":"acme"}}`)
		case "/repos/acme/app/releases":
			_ = json.NewEncoder(w).Encode([]githubRelease{{
				ID: 1, TagName: "v1", Body: "marker-notes",
				Assets: []githubReleaseAsset{
					{ID: 10, Name: "app.tgz", URL: api.URL + "/repos/acme/app/releases/assets/10", Size: 12, UpdatedAt: "t1"},
					{ID: 11, Name: "huge.bin", URL: api.URL + "/repos/acme/app/releases/assets/11", Size: 1 << 40, UpdatedAt: "t1"},
				},
			}})
		case "/repos/acme/app/releases/assets/10":
			if r.Header.Get("Authorization") != "Bearer [REDACTED]" || r.Header.Get("Accept") != "application/octet-stream" {
				t.Error("asset request must be authenticated and ask for the bytes")
			}
			http.Redirect(w, r, storage.URL+"/blob?sig=x", http.StatusFound)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer api.Close()

	cfg := Config{"api_base": api.URL}
	got := &collected{}
	err := scanGitHubReleases(t.Context(), cfg, staticGitHubToken("[REDACTED]"), api.URL, "", "acme/app", got.emit)
	var gap *engine.DegradedError
	if !errors.As(err, &gap) || gap.Total != 1 || !strings.Contains(gap.Failures[0].Source, "huge.bin") {
		t.Fatalf("err = %v, want one gap for the oversized asset", err)
	}
	if m := got.find("marker-asset"); len(m) != 1 || m[0].GitHub.File != "release:v1/app.tgz" {
		t.Errorf("asset metadata = %+v", m)
	}
	if len(got.find("marker-notes")) != 1 {
		t.Error("release notes not scanned")
	}
	if len(storageAuth) != 1 || storageAuth[0] != "" {
		t.Errorf("object storage received a GitHub login: %d request(s)", len(storageAuth))
	}

	again := &collected{}
	next := Config{"api_base": api.URL, configKeyIncrementalPreviousState: cfg[configKeyIncrementalNextState]}
	_ = scanGitHubReleases(t.Context(), next, staticGitHubToken("[REDACTED]"), api.URL, "", "acme/app", again.emit)
	if len(again.data) != 0 {
		t.Errorf("unchanged release emitted %d chunks", len(again.data))
	}
}

func TestScanGitHub_skipHistoryValidation(t *testing.T) {
	for _, cfg := range []Config{
		{"org": "acme", "skip_history": "true"},
		{"org": "acme", "skip_history": "true", "include_packages": "true", "include_comments": "true"},
		{"gist_urls": "abc123", "include_packages": "true"},
	} {
		cfg["token"] = "[REDACTED]"
		if err := scanGitHub(t.Context(), cfg, (&collected{}).emit); err == nil {
			t.Errorf("%v: want a configuration error", cfg)
		}
	}
}

func TestGitHubRegistryHost(t *testing.T) {
	for api, want := range map[string]string{
		"https://api.github.com":         "ghcr.io",
		"https://git.example.com/api/v3": "containers.git.example.com",
		"https://api.tenant.ghe.com":     "containers.tenant.ghe.com",
	} {
		if got, err := githubRegistryHost(Config{}, api); err != nil || got != want {
			t.Errorf("%s: %q, %v; want %q", api, got, err, want)
		}
	}
}

func TestGitHubPackageNameURL(t *testing.T) {
	c := newGitHubClient("https://api.github.com", nil)
	const base = "https://api.github.com/orgs/acme/packages/container/"
	if _, err := c.resolveURL(base + "nested%2Fapp/versions?per_page=100"); err != nil {
		t.Errorf("nested package name rejected: %v", err)
	}
	for _, bad := range []string{
		base + "..%2F..%2Fx/versions", base + "a%2F..%2Fb/versions", base + "a%2F%2e%2e/versions",
		base + "a%5cb/versions", base + "a%2Fb/other", "https://api.github.com/orgs/a%2Fb/packages/container/c/versions",
	} {
		if _, err := c.resolveURL(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

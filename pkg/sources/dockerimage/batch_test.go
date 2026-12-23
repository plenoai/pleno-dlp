package dockerimage

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/plenoai/pleno-dlp/pkg/engine"
	"github.com/plenoai/pleno-dlp/pkg/sources"
)

type testRegistry struct {
	host string
	mu   sync.Mutex
	gets map[string]int
	// truncate cuts the first n downloads of a blob in the middle.
	truncate map[string]int
}

func newTestRegistry(t *testing.T) *testRegistry {
	t.Helper()
	r := &testRegistry{gets: map[string]int{}, truncate: map[string]int{}}
	inner := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_, digest, isBlob := strings.Cut(req.URL.Path, "/blobs/")
		if req.Method == http.MethodGet && isBlob {
			r.mu.Lock()
			r.gets[digest]++
			cut := r.gets[digest] <= r.truncate[digest]
			r.mu.Unlock()
			if cut {
				rec := httptest.NewRecorder()
				inner.ServeHTTP(rec, req)
				w.Header().Set("Content-Length", rec.Header().Get("Content-Length"))
				_, _ = w.Write(rec.Body.Bytes()[:rec.Body.Len()/2])
				panic(http.ErrAbortHandler)
			}
		}
		inner.ServeHTTP(w, req)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	t.Cleanup(srv.Close)
	r.host = strings.TrimPrefix(srv.URL, "http://")
	return r
}

func (r *testRegistry) push(t *testing.T, path string, img v1.Image) string {
	t.Helper()
	ref, err := name.ParseReference(r.host + "/" + path)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, img); err != nil {
		t.Fatal(err)
	}
	return ref.String()
}

func fileLayer(t *testing.T, files map[string]string) v1.Layer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for file, body := range files {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: file, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	data := buf.Bytes()
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil })
	if err != nil {
		t.Fatal(err)
	}
	return layer
}

func image(t *testing.T, layers ...v1.Layer) v1.Image {
	t.Helper()
	img, err := mutate.AppendLayers(empty.Image, layers...)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func walk(t *testing.T, cfg Config) ([]*sources.Chunk, *Source, error) {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := &Source{}
	if err := s.Init(t.Context(), "test", 1, 1, false, raw, 4); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var chunks []*sources.Chunk
	err = s.Walk(t.Context(), func(c *sources.Chunk) error {
		mu.Lock()
		defer mu.Unlock()
		chunks = append(chunks, c)
		return nil
	})
	return chunks, s, err
}

func chunksWith(chunks []*sources.Chunk, text string) []*sources.Chunk {
	var out []*sources.Chunk
	for _, c := range chunks {
		if bytes.Contains(c.Data, []byte(text)) {
			out = append(out, c)
		}
	}
	return out
}

func TestWalk_sharedLayerIsFetchedOnceAndNamesEveryImage(t *testing.T) {
	reg := newTestRegistry(t)
	shared := fileLayer(t, map[string]string{"app/.env": "marker-shared"})
	a := reg.push(t, "team/a:1", image(t, shared, fileLayer(t, map[string]string{"a": "marker-a"})))
	b := reg.push(t, "team/b:1", image(t, shared, fileLayer(t, map[string]string{"b": "marker-b"})))

	chunks, _, err := walk(t, Config{Images: []string{a, b, a}})
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"marker-shared", "marker-a", "marker-b"} {
		if n := len(chunksWith(chunks, marker)); n != 1 {
			t.Errorf("%s: %d chunks, want 1", marker, n)
		}
	}
	if got := chunksWith(chunks, "marker-shared")[0].SourceMetadata.DockerImage.Images; !slices.Equal(got, []string{a, b}) {
		t.Errorf("Images = %v, want both references", got)
	}
	digest, err := shared.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if n := reg.gets[digest.String()]; n != 1 {
		t.Errorf("shared layer downloaded %d times, want 1", n)
	}
}

func TestWalk_missingImageIsAGapAndOthersContinue(t *testing.T) {
	reg := newTestRegistry(t)
	ok := reg.push(t, "team/ok:1", image(t, fileLayer(t, map[string]string{"f": "marker-ok"})))
	missing := reg.host + "/team/missing:1"

	chunks, _, err := walk(t, Config{Images: []string{missing, ok}})
	var gap *engine.DegradedError
	if !errors.As(err, &gap) || gap.Total != 1 || gap.Failures[0].Source != missing {
		t.Fatalf("err = %v, want one gap for the missing image", err)
	}
	if len(chunksWith(chunks, "marker-ok")) != 1 {
		t.Error("the readable image was not scanned")
	}
	if _, _, err := walk(t, Config{Image: missing}); err == nil || errors.As(err, &gap) {
		t.Errorf("single missing image: err = %v, want a fatal error", err)
	}
}

func TestWalk_retriesABrokenDownload(t *testing.T) {
	reg := newTestRegistry(t)
	noise := make([]byte, 0, 1<<20)
	for i := range 1 << 20 {
		noise = append(noise, byte('a'+(i*i/7)%26))
	}
	layer := fileLayer(t, map[string]string{"f": string(noise) + "marker-end"})
	ref := reg.push(t, "team/flaky:1", image(t, layer))
	digest, err := layer.Digest()
	if err != nil {
		t.Fatal(err)
	}

	reg.truncate[digest.String()] = 1
	chunks, s, err := walk(t, Config{Image: ref})
	if err != nil {
		t.Fatalf("one broken download must be retried: %v", err)
	}
	if len(chunksWith(chunks, "marker-end")) != 1 || len(s.nextState.Layers) != 1 {
		t.Error("the layer was not scanned to its end")
	}

	reg.truncate[digest.String()] = 1000
	_, s, err = walk(t, Config{Image: ref})
	var gap *engine.DegradedError
	if !errors.As(err, &gap) || len(s.nextState.Layers) != 0 {
		t.Errorf("a permanently broken layer must stay a gap outside the state: %v", err)
	}
}

func TestWalk_historyIsScanned(t *testing.T) {
	reg := newTestRegistry(t)
	img, err := mutate.Append(empty.Image, mutate.Addendum{
		Layer:   fileLayer(t, map[string]string{"f": "x"}),
		History: v1.History{CreatedBy: "RUN |1 GEM_AUTH=marker-arg bundle install"},
	})
	if err != nil {
		t.Fatal(err)
	}
	chunks, _, err := walk(t, Config{Image: reg.push(t, "team/history:1", img)})
	if err != nil {
		t.Fatal(err)
	}
	if got := chunksWith(chunks, "marker-arg"); len(got) != 1 || got[0].SourceMetadata.DockerImage.Layer != "config" {
		t.Errorf("build args missing from the config chunk: %d", len(got))
	}
}

func TestWalk_includeBinaryCoversWindowBoundaries(t *testing.T) {
	const marker = "marker-binary-[PII:PHONE]"
	body := bytes.Repeat([]byte{0}, 2*binaryWindow+100)
	copy(body[binaryWindow-10:], marker)
	copy(body[len(body)-len(marker):], marker)
	reg := newTestRegistry(t)
	ref := reg.push(t, "team/bin:1", image(t, fileLayer(t, map[string]string{"bin/app": string(body)})))

	chunks, _, err := walk(t, Config{Image: ref})
	if err != nil {
		t.Fatal(err)
	}
	if len(chunksWith(chunks, marker)) != 0 {
		t.Error("binaries are skipped by default")
	}
	chunks, _, err = walk(t, Config{Image: ref, IncludeBinary: true})
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, c := range chunks {
		found += bytes.Count(c.Data, []byte(marker))
	}
	if found != 2 {
		t.Errorf("found %d markers, want the one across the window boundary and the one at the end", found)
	}
}

func TestWalk_allPlatformsCoversAttestationsAndCacheBlobs(t *testing.T) {
	reg := newTestRegistry(t)
	amd := image(t, fileLayer(t, map[string]string{"f": "marker-amd64"}))
	arm := image(t, fileLayer(t, map[string]string{"f": "marker-arm64"}))
	attestation := image(t, static.NewLayer([]byte(`{"buildArg":"marker-attestation"}`), "application/vnd.in-toto+json"))
	index := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: amd, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: arm, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
		mutate.IndexAddendum{Add: attestation, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "unknown", Architecture: "unknown"}}},
	)
	ref, err := name.ParseReference(reg.host + "/team/multi:1")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(ref, index); err != nil {
		t.Fatal(err)
	}
	chunks, _, err := walk(t, Config{Image: ref.String()})
	if err != nil {
		t.Fatal(err)
	}
	if len(chunksWith(chunks, "marker-amd64")) != 1 || len(chunksWith(chunks, "marker-arm64")) != 0 {
		t.Error("the default must stay one platform")
	}
	chunks, _, err = walk(t, Config{Image: ref.String(), AllPlatforms: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"marker-amd64", "marker-arm64", "marker-attestation"} {
		if n := len(chunksWith(chunks, marker)); n != 1 {
			t.Errorf("%s: %d chunks, want 1", marker, n)
		}
	}

	// BuildKit cache manifests list layers and a cache config directly.
	layer := fileLayer(t, map[string]string{"f": "marker-cache"})
	cacheConfig := static.NewLayer([]byte(`{"records":"marker-config"}`), "application/vnd.buildkit.cacheconfig.v0")
	cache := mutate.IndexMediaType(empty.Index, types.OCIImageIndex)
	var manifests []v1.Descriptor
	for _, l := range []v1.Layer{layer, cacheConfig} {
		if err := remote.WriteLayer(ref.Context(), l); err != nil {
			t.Fatal(err)
		}
		digest, _ := l.Digest()
		size, _ := l.Size()
		mediaType, _ := l.MediaType()
		manifests = append(manifests, v1.Descriptor{Digest: digest, Size: size, MediaType: mediaType})
	}
	cacheRef := ref.Context().Tag("cache")
	if err := remote.Put(cacheRef, rawIndex{cache, manifests}); err != nil {
		t.Fatal(err)
	}
	chunks, _, err = walk(t, Config{Image: cacheRef.String(), AllPlatforms: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"marker-cache", "marker-config"} {
		if n := len(chunksWith(chunks, marker)); n != 1 {
			t.Errorf("%s: %d chunks, want 1", marker, n)
		}
	}
}

type rawIndex struct {
	v1.ImageIndex
	manifests []v1.Descriptor
}

func (r rawIndex) RawManifest() ([]byte, error) {
	return json.Marshal(v1.IndexManifest{SchemaVersion: 2, MediaType: types.OCIImageIndex, Manifests: r.manifests})
}

func TestWalk_incrementalSkipsLayersOfOtherImages(t *testing.T) {
	reg := newTestRegistry(t)
	shared := fileLayer(t, map[string]string{"s": "marker-shared"})
	a := reg.push(t, "team/a:1", image(t, shared))
	b := reg.push(t, "team/b:1", image(t, shared, fileLayer(t, map[string]string{"b": "marker-new"})))
	_, first, err := walk(t, Config{Image: a})
	if err != nil {
		t.Fatal(err)
	}
	s := &Source{}
	raw, _ := json.Marshal(Config{Images: []string{a, b}})
	if err := s.Init(context.Background(), "test", 1, 1, false, raw, 4); err != nil {
		t.Fatal(err)
	}
	if err := s.SetIncrementalState(first.IncrementalState()); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var chunks []*sources.Chunk
	if err := s.Walk(t.Context(), func(c *sources.Chunk) error {
		mu.Lock()
		defer mu.Unlock()
		chunks = append(chunks, c)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(chunksWith(chunks, "marker-shared")) != 0 || len(chunksWith(chunks, "marker-new")) != 1 {
		t.Error("only the layer absent from the previous state must be scanned")
	}
}

func TestWalk_layerOverTheLimitIsAGap(t *testing.T) {
	reg := newTestRegistry(t)
	ref := reg.push(t, "team/big:1", image(t, fileLayer(t, map[string]string{"f": strings.Repeat("x", 4096)})))
	_, s, err := walk(t, Config{Image: ref, MaxLayerSize: 2048})
	if err == nil || !strings.Contains(err.Error(), "max_layer_size") || len(s.nextState.Layers) != 0 {
		t.Errorf("err = %v, want a gap naming the limit", err)
	}
}

package dockerimage

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"math/big"
	"testing"

	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
	"github.com/plenoai/pleno-dlp/pkg/detectors/github"
)

// fakeClassicToken builds a random ghp_ token with a valid CRC32 suffix.
func fakeClassicToken(t *testing.T) string {
	t.Helper()
	var alphabet []byte
	for _, r := range [][2]byte{{'0', '9'}, {'A', 'Z'}, {'a', 'z'}} {
		for c := r[0]; c <= r[1]; c++ {
			alphabet = append(alphabet, c)
		}
	}
	b := make([]byte, 30)
	for i := range b {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			t.Fatal(err)
		}
		b[i] = alphabet[n.Int64()]
	}
	return "ghp_" + string(b) + detectors.CRC32Base62(string(b))
}

// TestChunks_layerPathsExposeTokenInDirectoryName: bundler stores private
// gem source credentials in compact_index cache directory names, so a
// token that appears only in a path must still be detected.
func TestChunks_layerPathsExposeTokenInDirectoryName(t *testing.T) {
	token := fakeClassicToken(t)
	dir := "root/.bundle/cache/compact_index/gems.example.com." + token + ".443.a1b2c3d4e5f6a7b8/"
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range []*tar.Header{
		{Typeflag: tar.TypeDir, Name: dir, Mode: 0755},
		{Typeflag: tar.TypeReg, Name: dir + "versions", Mode: 0644},
	} {
		if err := tw.WriteHeader(h); err != nil {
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
	img, err := mutate.AppendLayers(empty.Image, layer)
	if err != nil {
		t.Fatal(err)
	}
	s := &Source{name: "test", sourceID: 1, cfg: Config{Image: "t", MaxLayerSize: defaultMaxLayerSize}}
	chunks := collectChunks(t, s, img, "sha256:abc")

	var paths []byte
	n := 0
	for _, c := range chunks {
		if c.SourceMetadata.DockerImage.File == layerPathsFile {
			paths = c.Data
			n++
		}
	}
	if n != 1 {
		t.Fatalf("got %d layer path chunks, want 1", n)
	}
	results, err := github.Scanner{}.FromData(context.Background(), false, paths)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range results {
		if string(r.Raw) == token {
			found = true
		}
	}
	if !found {
		t.Errorf("GitHub detector missed the path token (%d results)", len(results))
	}
}

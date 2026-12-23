package dockerimage

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/sync/errgroup"

	"github.com/plenoai/pleno-dlp/pkg/engine"
	"github.com/plenoai/pleno-dlp/pkg/sources"
)

const (
	maxResolveConcurrency = 16
	layerAttempts         = 3
	maxZstdWindow         = 128 << 20
)

// resolvedImage is one manifest to scan. img is nil when an index lists a
// blob directly (BuildKit cache manifests); blobs carries those instead.
type resolvedImage struct {
	ref, digest string
	img         v1.Image
	blobs       []layerJob
}

// layerJob is one distinct layer and every image reference that contains it.
type layerJob struct {
	key      string
	layer    v1.Layer
	meta     sources.DockerImageMeta
	artifact bool
}

func sourceGap(source string, err error) engine.ScanFailure {
	return engine.ScanFailure{Kind: engine.FailureSource, Source: source, Err: err}
}

func degraded(failures []engine.ScanFailure) error {
	if len(failures) == 0 {
		return nil
	}
	return &engine.DegradedError{
		Total:    len(failures),
		Counts:   map[engine.FailureKind]int{engine.FailureSource: len(failures)},
		Failures: failures,
	}
}

func (s *Source) images() []string {
	seen := map[string]bool{}
	var out []string
	for _, ref := range append([]string{s.cfg.Image}, s.cfg.Images...) {
		if ref != "" && !seen[ref] {
			seen[ref] = true
			out = append(out, ref)
		}
	}
	return out
}

func (s *Source) newPuller(ctx context.Context) (*remote.Puller, error) {
	opts := []remote.Option{remote.WithContext(ctx)}
	if s.Auth != nil {
		opts = append(opts, remote.WithAuth(s.Auth))
	} else if s.cfg.Username != "" || s.cfg.Password != "" {
		opts = append(opts, remote.WithAuth(&authn.Basic{
			Username: s.cfg.Username,
			Password: s.cfg.Password,
		}))
	} else {
		opts = append(opts, remote.WithAuthFromKeychain(authn.DefaultKeychain))
	}
	if s.cfg.Platform != "" {
		p, err := parsePlatform(s.cfg.Platform)
		if err != nil {
			return nil, err
		}
		opts = append(opts, remote.WithPlatform(*p))
	}
	return remote.NewPuller(opts...)
}

// resolveAll fetches every manifest once and caches the result, so the
// incremental fingerprint and the scan share the same round-trips. A failing
// reference is a coverage gap unless it is the only one requested.
func (s *Source) resolveAll(ctx context.Context) ([]resolvedImage, []engine.ScanFailure, error) {
	if s.resolved != nil {
		return s.resolved, s.resolveGaps, nil
	}
	refs := s.images()
	var puller *remote.Puller
	if !s.cfg.FromDaemon {
		var err error
		if puller, err = s.newPuller(ctx); err != nil {
			return nil, nil, fmt.Errorf("docker-image: %w", err)
		}
	}
	found := make([][]resolvedImage, len(refs))
	gaps := make([][]engine.ScanFailure, len(refs))
	var g errgroup.Group
	g.SetLimit(min(maxResolveConcurrency, 2*max(1, s.concurrency)))
	for i, ref := range refs {
		g.Go(func() error {
			var err error
			if s.cfg.AllPlatforms && puller != nil {
				found[i], gaps[i], err = resolveTree(ctx, puller, ref)
			} else {
				found[i], err = s.resolveOne(ctx, puller, ref)
			}
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				err = fmt.Errorf("docker-image: load image %q: %w", ref, err)
				if len(refs) == 1 {
					return err
				}
				gaps[i] = append(gaps[i], sourceGap(ref, err))
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, nil, err
	}
	resolved := []resolvedImage{}
	var failures []engine.ScanFailure
	for i := range refs {
		resolved = append(resolved, found[i]...)
		failures = append(failures, gaps[i]...)
	}
	s.resolved, s.resolveGaps = resolved, failures
	return resolved, failures, nil
}

func (s *Source) resolveOne(ctx context.Context, puller *remote.Puller, ref string) ([]resolvedImage, error) {
	r, err := name.ParseReference(ref)
	if err != nil {
		return nil, fmt.Errorf("parse image ref: %w", err)
	}
	if puller == nil {
		img, err := loadFromDaemon(ctx, r)
		if err != nil {
			return nil, err
		}
		digest, err := digestString(img)
		if err != nil {
			return nil, err
		}
		return []resolvedImage{{ref: r.String(), digest: digest, img: img}}, nil
	}
	desc, err := puller.Get(ctx, r)
	if err != nil {
		return nil, fmt.Errorf("pull from registry: %w", err)
	}
	img, err := desc.Image()
	if err != nil {
		return nil, fmt.Errorf("pull from registry: %w", err)
	}
	digest, err := digestString(img)
	if err != nil {
		return nil, err
	}
	return []resolvedImage{{ref: r.String(), digest: digest, img: img}}, nil
}

// resolveTree walks an index to every platform image, attestation and
// directly listed blob. A child that cannot be fetched is a gap.
func resolveTree(ctx context.Context, puller *remote.Puller, ref string) ([]resolvedImage, []engine.ScanFailure, error) {
	root, err := name.ParseReference(ref)
	if err != nil {
		return nil, nil, fmt.Errorf("parse image ref: %w", err)
	}
	var out []resolvedImage
	var gaps []engine.ScanFailure
	seen := map[string]bool{}
	var walk func(r name.Reference) error
	walk = func(r name.Reference) error {
		desc, err := puller.Get(ctx, r)
		if err != nil {
			return fmt.Errorf("pull from registry: %w", err)
		}
		if seen[desc.Digest.String()] {
			return nil
		}
		seen[desc.Digest.String()] = true
		if !desc.MediaType.IsIndex() {
			img, err := desc.Image()
			if err != nil {
				return err
			}
			out = append(out, resolvedImage{ref: root.String(), digest: desc.Digest.String(), img: img})
			return nil
		}
		index, err := desc.ImageIndex()
		if err != nil {
			return err
		}
		manifest, err := index.IndexManifest()
		if err != nil {
			return err
		}
		listed := resolvedImage{ref: root.String(), digest: desc.Digest.String()}
		for _, child := range manifest.Manifests {
			childRef := root.Context().Digest(child.Digest.String())
			if child.MediaType.IsIndex() || child.MediaType.IsImage() {
				if err := walk(childRef); err != nil {
					if ctx.Err() != nil {
						return ctx.Err()
					}
					gaps = append(gaps, sourceGap(childRef.String(), err))
				}
				continue
			}
			layer, err := puller.Layer(ctx, childRef)
			if err != nil {
				gaps = append(gaps, sourceGap(childRef.String(), err))
				continue
			}
			listed.blobs = append(listed.blobs, layerJob{key: child.Digest.String(), layer: layer, artifact: !child.MediaType.IsLayer()})
		}
		if len(listed.blobs) > 0 {
			out = append(out, listed)
		}
		return nil
	}
	if err := walk(root); err != nil {
		return nil, nil, err
	}
	return out, gaps, nil
}

// Walk resolves every configured image, then scans each distinct config and
// layer once. Layers run concurrently; emit must be safe for concurrent use.
func (s *Source) Walk(ctx context.Context, emit func(*sources.Chunk) error) error {
	images, gaps, err := s.resolveAll(ctx)
	if err != nil {
		return err
	}
	return s.walkImages(ctx, images, gaps, emit)
}

func (s *Source) walkImages(ctx context.Context, images []resolvedImage, gaps []engine.ScanFailure, emit func(*sources.Chunk) error) error {
	single := len(images) == 1 && len(gaps) == 0
	var order []string
	jobs := map[string]*layerJob{}
	add := func(im resolvedImage, job layerJob) {
		if have := jobs[job.key]; have != nil {
			if refs := have.meta.Images; refs[len(refs)-1] != im.ref {
				have.meta.Images = append(refs, im.ref)
			}
			return
		}
		job.meta = sources.DockerImageMeta{Image: im.ref, Images: []string{im.ref}, Digest: im.digest, Layer: job.key}
		jobs[job.key] = &job
		order = append(order, job.key)
	}
	configs := map[string]*sources.Chunk{}
	var configOrder []string
	for _, im := range images {
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, b := range im.blobs {
			add(im, b)
		}
		if im.img == nil {
			continue
		}
		layers, key, chunk, err := s.inspectImage(im)
		if err != nil {
			if single {
				return err
			}
			gaps = append(gaps, sourceGap(im.ref+"@"+im.digest, err))
			continue
		}
		for _, l := range layers {
			add(im, l)
		}
		if chunk == nil {
			continue
		}
		if have := configs[key]; have != nil {
			m := have.SourceMetadata.DockerImage
			if m.Images[len(m.Images)-1] != im.ref {
				m.Images = append(m.Images, im.ref)
			}
			continue
		}
		configs[key] = chunk
		configOrder = append(configOrder, key)
	}
	for _, key := range configOrder {
		if err := emit(configs[key]); err != nil {
			return err
		}
	}

	next := &incrementalState{Version: 1, Layers: map[string]bool{}}
	s.nextState = next
	var mu sync.Mutex
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(max(1, s.concurrency))
	for _, key := range order {
		job := jobs[key]
		if s.layerScanned(key) {
			mu.Lock()
			next.Layers[key] = true
			mu.Unlock()
			continue
		}
		g.Go(func() error {
			if err := gctx.Err(); err != nil {
				return err
			}
			gap, err := s.scanLayer(gctx, job, emit)
			if err != nil {
				return err
			}
			mu.Lock()
			defer mu.Unlock()
			if gap != nil {
				// A layer read only partially stays out of the incremental
				// state so the next run rescans it (#975).
				gaps = append(gaps, sourceGap(job.meta.Image+"@"+key, gap))
				return nil
			}
			next.Layers[key] = true
			if s.LayerDone != nil {
				s.LayerDone(key)
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return err
	}
	return degraded(gaps)
}

// inspectImage lists an image's layers and renders its config chunk.
func (s *Source) inspectImage(im resolvedImage) ([]layerJob, string, *sources.Chunk, error) {
	layers, err := im.img.Layers()
	if err != nil {
		return nil, "", nil, fmt.Errorf("docker-image: get layers: %w", err)
	}
	jobs := make([]layerJob, 0, len(layers))
	for _, layer := range layers {
		job := layerJob{layer: layer}
		if mt, err := layer.MediaType(); err == nil {
			job.artifact = !mt.IsLayer()
		}
		id, err := layer.DiffID()
		if err != nil {
			// OCI artifacts have no rootfs; their blobs are content-addressed too.
			if id, err = layer.Digest(); err != nil {
				return nil, "", nil, fmt.Errorf("docker-image: layer digest: %w", err)
			}
		}
		job.key = id.String()
		jobs = append(jobs, job)
	}
	key, err := im.img.ConfigName()
	if err != nil {
		return nil, "", nil, fmt.Errorf("docker-image: config digest: %w", err)
	}
	data, err := configText(im.img)
	if err != nil {
		return nil, "", nil, err
	}
	if len(data) == 0 {
		return jobs, "", nil, nil
	}
	return jobs, key.String(), s.newChunk(sources.DockerImageMeta{
		Image: im.ref, Images: []string{im.ref}, Digest: im.digest, Layer: "config",
	}, "", data), nil
}

// scanLayer retries a layer whose registry stream broke. Chunks emitted
// before the break are emitted again; findings dedup by layer and file.
func (s *Source) scanLayer(ctx context.Context, job *layerJob, emit func(*sources.Chunk) error) (gap error, err error) {
	for attempt := 1; ; attempt++ {
		broken := &errReader{}
		gap, err = s.emitLayer(ctx, job, broken, emit)
		if err != nil || gap == nil || broken.err == nil || attempt == layerAttempts {
			return gap, err
		}
	}
}

// errReader records a transport error so it is not mistaken for a corrupt layer.
type errReader struct {
	r   io.Reader
	err error
}

func (e *errReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		e.err = err
	}
	return n, err
}

type readCloser struct {
	io.Reader
	close func() error
}

func (r readCloser) Close() error { return r.close() }

// openLayer returns the uncompressed layer stream. Registry layers are
// decompressed here because klauspost's inflate is faster than the standard
// library's, which layer.Uncompressed uses.
func (s *Source) openLayer(layer v1.Layer, broken *errReader) (io.ReadCloser, error) {
	if s.cfg.FromDaemon || !s.remote {
		return layer.Uncompressed()
	}
	rc, err := layer.Compressed()
	if err != nil {
		broken.err = err
		return nil, err
	}
	broken.r = rc
	br := bufio.NewReaderSize(broken, 256<<10)
	magic, _ := br.Peek(4)
	switch {
	case len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b:
		zr, err := gzip.NewReader(br)
		if err != nil {
			_ = rc.Close()
			return nil, err
		}
		return readCloser{zr, func() error { return errors.Join(zr.Close(), rc.Close()) }}, nil
	case string(magic) == "\x28\xb5\x2f\xfd":
		zr, err := zstd.NewReader(br, zstd.WithDecoderMaxWindow(maxZstdWindow))
		if err != nil {
			_ = rc.Close()
			return nil, err
		}
		return readCloser{zr, func() error { zr.Close(); return rc.Close() }}, nil
	}
	return readCloser{br, rc.Close}, nil
}

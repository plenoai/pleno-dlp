// Package dockerimage scans OCI/Docker image layers and the image config blob
// for secrets. It supports both registry pull (no daemon required) and local
// Docker daemon images via the from_daemon config flag.
//
// What is scanned:
//   - Image config blob: ENV, Labels, Cmd, Entrypoint (rendered as KEY=VALUE
//     lines) and the build history, which records RUN commands and build args
//   - Every regular file in every layer whose content is not binary, or every
//     file with include_binary
//
// Several images can be scanned in one run. Each distinct layer is fetched and
// scanned once, and its findings name every image that contains it.
//
// Layer order follows the OCI spec (base → top); files overwritten in later
// layers are scanned in each layer independently (union-FS view is not
// reconstructed — this is intentional: a secret deleted in a later layer is
// still present in the earlier one).
package dockerimage

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/daemon"

	"github.com/plenoai/pleno-dlp/pkg/archive"
	"github.com/plenoai/pleno-dlp/pkg/engine"
	"github.com/plenoai/pleno-dlp/pkg/sources"
)

const (
	defaultMaxLayerSize int64 = 16 << 30 // layers are streamed, so this only bounds decompression bombs
	binarySniffLen            = 512
	layerBufferSize           = 256 << 10
	maxBuffered               = 500 << 20 // larger files are scanned in windows
	binaryWindow              = 8 << 20
	binaryOverlap             = 16 << 10
)

func init() {
	sources.Register(sources.SourceDockerImage, func() sources.Source { return &Source{} })
}

// Config is the JSON configuration for the docker-image source.
type Config struct {
	// Image is the image reference, e.g. "docker.io/library/alpine:3.20" or
	// "sha256:<digest>". Image or Images is required.
	Image string `json:"image"`

	// Images adds further references to the same run.
	Images []string `json:"images,omitempty"`

	// AllPlatforms scans every entry of a manifest list, including build
	// attestations and BuildKit cache blobs, instead of one platform.
	AllPlatforms bool `json:"all_platforms,omitempty"`

	// IncludeBinary also scans files that look binary.
	IncludeBinary bool `json:"include_binary,omitempty"`

	// Platform selects a manifest list entry, e.g. "linux/amd64".
	// Ignored for single-arch images.
	Platform string `json:"platform,omitempty"`

	// FromDaemon, when true, loads the image from the local Docker daemon
	// instead of pulling from a registry.
	FromDaemon bool `json:"from_daemon,omitempty"`

	// Username / Password for registry authentication.
	// When empty, keychain auth (docker config, credential helpers) is used.
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`

	// MaxLayerSize caps how many bytes are read per layer (default 16 GiB).
	MaxLayerSize int64 `json:"max_layer_size,omitempty"`

	// Include / Exclude are glob patterns matched against file paths inside
	// each layer. Exclude takes priority over Include.
	Include []string `json:"include,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
}

type Source struct {
	name        string
	jobID       int64
	sourceID    int64
	verify      bool
	concurrency int
	cfg         Config

	hasPreviousState bool
	previousState    *incrementalState
	nextState        *incrementalState

	remote      bool
	resolved    []resolvedImage
	resolveGaps []engine.ScanFailure

	// Auth, when set, replaces the configured registry login.
	Auth authn.Authenticator

	// LayerDone, when set, is called serially after each completed layer.
	LayerDone func(key string)
}

// incrementalState records which layer diffIDs a previous scan already
// covered. Layers are content-addressed and immutable, so membership alone
// (no size/mtime comparison) is a sufficient and exact skip condition.
type incrementalState struct {
	Version int             `json:"version"`
	Layers  map[string]bool `json:"layers,omitempty"`
}

func (s *Source) Type() sources.SourceType { return sources.SourceDockerImage }

func (s *Source) Init(_ context.Context, name string, jobID, sourceID int64, verify bool, cfgJSON []byte, concurrency int) error {
	var cfg Config
	if len(cfgJSON) > 0 {
		if err := json.Unmarshal(cfgJSON, &cfg); err != nil {
			return fmt.Errorf("docker-image: invalid config json: %w", err)
		}
	}
	if cfg.Image == "" && len(cfg.Images) == 0 {
		return errors.New("docker-image: config.image or config.images must be set")
	}
	if cfg.Platform != "" {
		if cfg.AllPlatforms {
			return errors.New("docker-image: platform and all_platforms are mutually exclusive")
		}
		if _, err := parsePlatform(cfg.Platform); err != nil {
			return fmt.Errorf("docker-image: %w", err)
		}
	}
	if cfg.FromDaemon && cfg.AllPlatforms {
		return errors.New("docker-image: the Docker daemon holds one platform; all_platforms needs a registry")
	}
	if cfg.MaxLayerSize <= 0 {
		cfg.MaxLayerSize = defaultMaxLayerSize
	}
	for _, p := range append(append([]string{}, cfg.Include...), cfg.Exclude...) {
		if _, err := filepath.Match(p, ""); err != nil {
			return fmt.Errorf("docker-image: invalid glob %q: %w", p, err)
		}
	}
	if concurrency <= 0 {
		concurrency = 1
	}
	s.name = name
	s.jobID = jobID
	s.sourceID = sourceID
	s.verify = verify
	s.concurrency = concurrency
	s.cfg = cfg
	s.remote = !cfg.FromDaemon
	return nil
}

func (s *Source) Chunks(ctx context.Context, ch chan<- *sources.Chunk) error {
	return s.Walk(ctx, func(c *sources.Chunk) error { return sendChunk(ctx, ch, c) })
}

// chunksFromImage runs the scan against an already-resolved v1.Image, so
// tests can exercise it against a synthetic image without a registry/daemon.
func (s *Source) chunksFromImage(ctx context.Context, img v1.Image, ref, digest string, ch chan<- *sources.Chunk) error {
	return s.walkImages(ctx, []resolvedImage{{ref: ref, digest: digest, img: img}}, nil,
		func(c *sources.Chunk) error { return sendChunk(ctx, ch, c) })
}

func (s *Source) layerScanned(diffID string) bool {
	return s.hasPreviousState && s.previousState != nil && s.previousState.Layers[diffID]
}

func (s *Source) SetIncrementalState(previous json.RawMessage) error {
	s.hasPreviousState = false
	s.previousState = nil
	s.nextState = nil
	if len(previous) == 0 || string(previous) == "null" {
		return nil
	}
	var state incrementalState
	if err := json.Unmarshal(previous, &state); err != nil {
		return err
	}
	if state.Layers == nil {
		state.Layers = map[string]bool{}
	}
	s.hasPreviousState = true
	s.previousState = &state
	return nil
}

func (s *Source) IncrementalState() json.RawMessage {
	if s.nextState == nil {
		return nil
	}
	data, err := json.Marshal(s.nextState)
	if err != nil {
		return nil
	}
	return data
}

// ResourceFingerprint hashes the source config plus every image's config
// digest and per-layer diffIDs, so unchanged images (by content, not just
// by tag) short-circuit the scan.
func (s *Source) ResourceFingerprint(ctx context.Context) (string, error) {
	images, gaps, err := s.resolveAll(ctx)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	for _, gap := range gaps {
		writeHash(h, "gap:"+gap.Source)
	}
	for _, im := range images {
		if im.img == nil {
			writeHash(h, im.ref+"@"+im.digest)
			continue
		}
		fp, err := s.fingerprintFromImage(im.img, im.ref, im.digest)
		if err != nil {
			return "", err
		}
		writeHash(h, fp)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// fingerprintFromImage computes the fingerprint from an already-resolved
// v1.Image, so tests can exercise it against a synthetic image. The manifest
// digest already covers the layers.
func (s *Source) fingerprintFromImage(img v1.Image, ref, digest string) (string, error) {
	cfgHash, err := img.ConfigName()
	if err != nil {
		return "", fmt.Errorf("docker-image: config digest: %w", err)
	}
	h := sha256.New()
	writeHash(h, "docker-image-v2")
	writeHash(h, ref)
	writeHash(h, s.cfg.Platform)
	writeHash(h, strconv.FormatInt(s.cfg.MaxLayerSize, 10))
	writeHash(h, strings.Join(s.cfg.Include, ","))
	writeHash(h, strings.Join(s.cfg.Exclude, ","))
	writeHash(h, strconv.FormatBool(s.cfg.AllPlatforms))
	writeHash(h, strconv.FormatBool(s.cfg.IncludeBinary))
	writeHash(h, digest)
	writeHash(h, cfgHash.String())
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeHash(h hash.Hash, s string) {
	_, _ = h.Write([]byte(s))
	_, _ = h.Write([]byte{0})
}

func loadFromDaemon(ctx context.Context, r name.Reference) (v1.Image, error) {
	img, err := daemon.Image(r, daemon.WithContext(ctx))
	if err != nil {
		return nil, fmt.Errorf("load from daemon: %w", err)
	}
	return img, nil
}

// configText renders ENV, labels, Cmd, Entrypoint and the build history as
// lines, so detectors can match secrets baked into the image environment or
// passed as build args. A config that is not an image config (OCI artifacts)
// is returned verbatim.
func configText(img v1.Image) ([]byte, error) {
	raw, err := img.RawConfigFile()
	if err != nil {
		return nil, fmt.Errorf("docker-image: read config: %w", err)
	}
	cf, err := img.ConfigFile()
	if err != nil {
		return raw, nil
	}
	var lines []string
	lines = append(lines, cf.Config.Env...)
	labels := make([]string, 0, len(cf.Config.Labels))
	for k, v := range cf.Config.Labels {
		labels = append(labels, k+"="+v)
	}
	slices.Sort(labels)
	lines = append(lines, labels...)
	if len(cf.Config.Cmd) > 0 {
		lines = append(lines, "CMD="+strings.Join(cf.Config.Cmd, " "))
	}
	if len(cf.Config.Entrypoint) > 0 {
		lines = append(lines, "ENTRYPOINT="+strings.Join(cf.Config.Entrypoint, " "))
	}
	for _, h := range cf.History {
		for _, text := range []string{h.CreatedBy, h.Comment} {
			if text != "" {
				lines = append(lines, text)
			}
		}
	}
	return []byte(strings.Join(lines, "\n")), nil
}

func (s *Source) newChunk(meta sources.DockerImageMeta, file string, data []byte) *sources.Chunk {
	meta.File = file
	return &sources.Chunk{
		SourceID:       s.sourceID,
		SourceType:     sources.SourceDockerImage,
		SourceName:     s.name,
		Data:           data,
		SourceMetadata: sources.Metadata{DockerImage: &meta},
	}
}

// rawRemainderFile names the chunk that carries the unparsed bytes of a
// corrupt or truncated layer tar.
const rawRemainderFile = "(corrupt layer remainder)"

// layerPathsFile names the per-layer chunk listing every tar entry name, so
// credentials embedded in directory or file names (for example bundler's
// compact_index cache directories) are scanned.
const layerPathsFile = "(layer paths)"

// blobFile names the chunk of a blob that is not a filesystem layer, such as
// a build attestation.
const blobFile = "(blob)"

// maxRawCapture bounds how many already-consumed bytes (padding, skipped
// entry bodies, the failing header) are retained for the raw fallback.
const maxRawCapture = 1 << 20

// boundedCapture records at most limit bytes written since the last reset.
type boundedCapture struct {
	buf   []byte
	limit int
}

func (b *boundedCapture) Write(p []byte) (int, error) {
	if room := b.limit - len(b.buf); room > 0 {
		b.buf = append(b.buf, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

func (b *boundedCapture) reset() { b.buf = b.buf[:0] }

// emitLayer streams files from one OCI layer (a compressed tar) and emits
// text files as individual chunks. A corrupt or truncated tar does not stop
// silently: the unparsed remainder is emitted as one raw chunk (consistent
// with the #970 archive fallback) and returned as gap so the caller records
// a coverage failure and keeps the layer out of the incremental state
// (#975). err is reserved for fatal errors (cancellation).
func (s *Source) emitLayer(ctx context.Context, job *layerJob, broken *errReader, emit func(*sources.Chunk) error) (gap error, err error) {
	send := func(file string, data []byte) error { return emit(s.newChunk(job.meta, file, data)) }
	rc, err := s.openLayer(job.layer, broken)
	if err != nil {
		return fmt.Errorf("docker-image: open layer %s: %w", job.key, err), nil
	}
	defer rc.Close()

	layerLimit := &io.LimitedReader{R: rc, N: s.cfg.MaxLayerSize}
	limited := bufio.NewReaderSize(layerLimit, layerBufferSize)
	defer func() {
		if gap != nil && layerLimit.N <= 0 {
			gap = fmt.Errorf("docker-image: layer exceeds max_layer_size %d, rest not scanned: %w", s.cfg.MaxLayerSize, gap)
		}
	}()
	if job.artifact {
		if head, _ := limited.Peek(binarySniffLen); !looksLikeTar(head) {
			rerr, err := sendWindows(limited, blobFile, send)
			if err != nil {
				return nil, err
			}
			if rerr != nil {
				return fmt.Errorf("docker-image: blob %s: %w", job.key, rerr), nil
			}
			return nil, nil
		}
	}

	var paths []byte
	flushPaths := func() error {
		if len(paths) == 0 {
			return nil
		}
		return send(layerPathsFile, paths)
	}

	capture := &boundedCapture{limit: maxRawCapture}
	tr := tar.NewReader(io.TeeReader(limited, capture))
	body := bufio.NewReaderSize(nil, 32<<10)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		capture.reset()
		hdr, nerr := tr.Next()
		if errors.Is(nerr, io.EOF) {
			return nil, flushPaths()
		}
		if nerr != nil {
			if err := flushPaths(); err != nil {
				return nil, err
			}
			rest, rerr := io.ReadAll(io.LimitReader(limited, maxBuffered))
			raw := append(append([]byte{}, capture.buf...), rest...)
			if len(raw) > 0 {
				if err := send(rawRemainderFile, raw); err != nil {
					return nil, err
				}
			}
			gap := fmt.Errorf("docker-image: layer %s: corrupt-archive: %w", job.key, nerr)
			if rerr != nil {
				gap = fmt.Errorf("%w (remainder read: %v)", gap, rerr)
			}
			return gap, nil
		}
		for _, p := range []string{hdr.Name, hdr.Linkname} {
			if p != "" && len(paths)+len(p)+1 <= maxBuffered {
				paths = append(append(paths, p...), '\n')
			}
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if hdr.Size == 0 {
			continue
		}
		if !s.pathAllowed(hdr.Name) {
			continue
		}

		// Decide from the first bytes whether to buffer the file at all: most
		// of an image's volume is binaries that are skipped.
		body.Reset(tr)
		head, _ := body.Peek(binarySniffLen)
		// Archives (and orphan split volumes) are binary but must reach the
		// engine, which expands them or reports the gap and scans the raw
		// bytes (#970).
		plainBinary := isBinary(head) && !archive.LooksLikeArchive(head) && !archive.OrphanVolumeName(filepath.Base(hdr.Name))
		if plainBinary && !s.cfg.IncludeBinary {
			continue
		}
		var rerr error
		if hdr.Size > maxBuffered || (plainBinary && hdr.Size > binaryWindow) {
			rerr, err = sendWindows(body, hdr.Name, send)
			if err != nil {
				return nil, err
			}
		} else {
			var data []byte
			data, rerr = readBody(body, hdr.Size)
			if len(data) > 0 {
				if err := send(hdr.Name, data); err != nil {
					return nil, err
				}
			}
		}
		if rerr != nil {
			// Truncated entry body: what was read is scanned, then report the gap.
			if err := flushPaths(); err != nil {
				return nil, err
			}
			return fmt.Errorf("docker-image: layer %s: corrupt-entry %s: %w", job.key, hdr.Name, rerr), nil
		}
	}
}

// readBody reads one entry. The header size is untrusted, so it only sizes
// the first allocation up to a small bound.
func readBody(r io.Reader, size int64) ([]byte, error) {
	buf := bytes.NewBuffer(make([]byte, 0, min(size, 1<<20)+bytes.MinRead))
	_, err := buf.ReadFrom(r)
	return buf.Bytes(), err
}

// sendWindows emits a body in overlapping windows, so a large file never has to be resident as a whole.
func sendWindows(r io.Reader, file string, send func(string, []byte) error) (rerr error, err error) {
	var tail []byte
	for {
		window := make([]byte, binaryWindow)
		n := copy(window, tail)
		m, rerr := io.ReadFull(r, window[n:])
		if m > 0 {
			if err := send(file, window[:n+m]); err != nil {
				return nil, err
			}
		}
		if errors.Is(rerr, io.EOF) {
			return nil, nil
		}
		if errors.Is(rerr, io.ErrUnexpectedEOF) {
			// ReadFull reports a short last window and a truncated body alike.
			_, probe := r.Read(make([]byte, 1))
			if errors.Is(probe, io.EOF) {
				return nil, nil
			}
			return rerr, nil
		}
		if rerr != nil {
			return rerr, nil
		}
		tail = window[len(window)-binaryOverlap:]
	}
}

func looksLikeTar(head []byte) bool {
	return len(head) > 262 && (string(head[257:262]) == "ustar" || len(bytes.Trim(head, "\x00")) == 0)
}

func (s *Source) pathAllowed(p string) bool {
	base := filepath.Base(p)
	for _, pat := range s.cfg.Exclude {
		if matchGlob(pat, p) || matchGlob(pat, base) {
			return false
		}
	}
	if len(s.cfg.Include) == 0 {
		return true
	}
	for _, pat := range s.cfg.Include {
		if matchGlob(pat, p) || matchGlob(pat, base) {
			return true
		}
	}
	return false
}

func matchGlob(pattern, name string) bool {
	ok, _ := filepath.Match(pattern, name)
	return ok
}

func isBinary(b []byte) bool {
	n := len(b)
	if n > binarySniffLen {
		n = binarySniffLen
	}
	return bytes.IndexByte(b[:n], 0x00) >= 0
}

func sendChunk(ctx context.Context, ch chan<- *sources.Chunk, chunk *sources.Chunk) error {
	select {
	case ch <- chunk:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func digestString(img v1.Image) (string, error) {
	h, err := img.Digest()
	if err != nil {
		return "", fmt.Errorf("docker-image: compute digest: %w", err)
	}
	return h.String(), nil
}

func parsePlatform(s string) (*v1.Platform, error) {
	parts := strings.SplitN(s, "/", 3)
	if len(parts) < 2 {
		return nil, fmt.Errorf("invalid platform %q (want OS/arch)", s)
	}
	p := &v1.Platform{OS: parts[0], Architecture: parts[1]}
	if len(parts) == 3 {
		p.Variant = parts[2]
	}
	return p, nil
}

var _ sources.Source = (*Source)(nil)
var _ sources.ResourceFingerprinter = (*Source)(nil)
var _ sources.IncrementalStateSource = (*Source)(nil)

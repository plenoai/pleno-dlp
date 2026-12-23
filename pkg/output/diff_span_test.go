package output

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
	"github.com/plenoai/pleno-dlp/pkg/engine"
	"github.com/plenoai/pleno-dlp/pkg/sources"
	"github.com/plenoai/pleno-dlp/pkg/sources/stdin"
)

const diffMark = "tok_synthetic01"

// markDetector reports every diffMark. With positions it takes the engine's
// explicit-range path; without, the engine locates Raw itself.
type markDetector struct{}

func (markDetector) Type() detectors.DetectorType { return detectors.AWS }
func (markDetector) Keywords() []string           { return []string{"tok_"} }
func (markDetector) FromData(_ context.Context, _ bool, data []byte) ([]detectors.Result, error) {
	if !bytes.Contains(data, []byte(diffMark)) {
		return nil, nil
	}
	return []detectors.Result{{DetectorType: detectors.AWS, Raw: []byte(diffMark)}}, nil
}

type positionedMarkDetector struct{ markDetector }

func (positionedMarkDetector) FromDataWithPositions(_ context.Context, _ bool, data []byte) ([]detectors.Result, []detectors.ResultPosition, error) {
	var results []detectors.Result
	var positions []detectors.ResultPosition
	for from := 0; ; {
		i := bytes.Index(data[from:], []byte(diffMark))
		if i < 0 {
			return results, positions, nil
		}
		start := from + i
		from = start + len(diffMark)
		results = append(results, detectors.Result{DetectorType: detectors.AWS, Raw: data[start:from]})
		positions = append(positions, detectors.ResultPosition{Start: int64(start), End: int64(from)})
	}
}

// chunkTap forwards a source's chunks after edit rewrites them.
type chunkTap struct {
	sources.Source
	edit func(*sources.Chunk)
}

func (s chunkTap) Chunks(ctx context.Context, out chan<- *sources.Chunk) error {
	in := make(chan *sources.Chunk, 1)
	if err := s.Source.Chunks(ctx, in); err != nil {
		return err
	}
	c := <-in
	s.edit(c)
	out <- c
	return nil
}

type recordSink struct {
	mu      sync.Mutex
	records []jsonRecord
}

func (s *recordSink) Emit(f engine.Finding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, toJSONRecord(f))
}
func (s *recordSink) Close() error { return nil }

func scanDiffSource(t *testing.T, d detectors.Detector, patch string, edit func(*sources.Chunk)) []jsonRecord {
	t.Helper()
	src := &stdin.Source{}
	config, err := json.Marshal(stdin.Config{Diff: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := src.Init(t.Context(), "diff", 0, 0, false, config, 1); err != nil {
		t.Fatal(err)
	}
	src.SetReader(iotest.OneByteReader(strings.NewReader(patch)))
	sink := &recordSink{}
	eng := engine.NewWithDetectors([]detectors.Detector{d}, engine.Options{NoVerify: true, Concurrency: 1}, sink)
	if err := eng.Run(t.Context(), chunkTap{src, edit}); err != nil {
		t.Fatal(err)
	}
	return sink.records
}

// openReader turns a buffered chunk into the replayable-reader form.
func openReader(c *sources.Chunk) {
	data := c.Data
	c.Data = nil
	c.Open = func(context.Context) (io.ReaderAt, io.Closer, int64, error) {
		return bytes.NewReader(data), io.NopCloser(nil), int64(len(data)), nil
	}
}

// Go callers that feed the stdin source a patch get patch offsets whether the
// engine scans the reduced diff from memory or through a reader.
func TestDiffSpansFromMemoryAndReader(t *testing.T) {
	// The padding pushes the second mark into a later scan window.
	patch := "--- a/a.txt\n+++ b/a.txt\n@@ -1,2 +1,2 @@\n 文脈 " + diffMark + "\n-" + diffMark + "\n+鍵=" + diffMark + "\n" +
		"@@ -9,0 +10,5001 @@\n" + strings.Repeat("+padding line\n", 5000) + "+two=" + diffMark + "\n"
	first := strings.Index(patch, "+鍵=") + len("+鍵=")
	last := strings.LastIndex(patch, diffMark)
	for _, tc := range []struct {
		name     string
		detector detectors.Detector
		edit     func(*sources.Chunk)
		want     []int
	}{
		{"memory", markDetector{}, func(*sources.Chunk) {}, []int{first, last}},
		{"memory positions", positionedMarkDetector{}, func(*sources.Chunk) {}, []int{first, last}},
		// Without positions a stream resolves equal values to the earliest one.
		{"reader", markDetector{}, openReader, []int{first, first}},
		{"reader positions", positionedMarkDetector{}, openReader, []int{first, last}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []int
			for _, r := range scanDiffSource(t, tc.detector, patch, tc.edit) {
				if r.Start == nil || r.End == nil || *r.End > len(patch) || patch[*r.Start:*r.End] != diffMark {
					t.Fatalf("span %v..%v does not select the mark", r.Start, r.End)
				}
				got = append(got, *r.Start)
			}
			slices.Sort(got)
			if !slices.Equal(slices.Compact(got), slices.Compact(tc.want)) {
				t.Fatalf("starts = %v, want %v", got, tc.want)
			}
		})
	}
}

// An archive entry has no position in the patch, so its offsets stay relative
// to the entry and are not shifted by the diff map.
func TestDiffOffsetsDoNotApplyToArchiveEntries(t *testing.T) {
	var archive bytes.Buffer
	w := gzip.NewWriter(&archive)
	if _, err := w.Write([]byte("entry " + diffMark + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	records := scanDiffSource(t, markDetector{}, "+++ b/a\n@@ -0,0 +1 @@\n+x\n", func(c *sources.Chunk) {
		c.Data = archive.Bytes()
		c.SourceMetadata.Stdin.Locations = nil
		c.InputOffsets = sources.OffsetMap{{Body: 0, Input: 1000}}
	})
	if len(records) != 1 || records[0].ExtraData["archive_path"] == "" || records[0].Start == nil || *records[0].Start != len("entry ") {
		t.Fatalf("archive entry record = %+v", records)
	}
}

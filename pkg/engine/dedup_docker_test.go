package engine

import (
	"testing"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
	"github.com/plenoai/pleno-dlp/pkg/sources"
)

type countSink struct{ n int }

func (c *countSink) Emit(Finding) { c.n++ }
func (c *countSink) Close() error { return nil }

func TestDedup_dockerImageKeepsEachLocation(t *testing.T) {
	sink := &countSink{}
	d := NewDedup(sink)
	for _, m := range []sources.DockerImageMeta{
		{Digest: "i1", Layer: "l1", File: "a", Line: 1},
		{Digest: "i1", Layer: "l1", File: "a", Line: 9}, // same file: collapses
		{Digest: "i1", Layer: "l1", File: "b"},
		{Digest: "i2", Layer: "l2", File: "a"},
		{Digest: "i1", Layer: "config"},
		{Digest: "i2", Layer: "config"},
	} {
		d.Emit(Finding{
			Result: detectors.Result{Raw: []byte("same")},
			Chunk:  &sources.Chunk{SourceType: sources.SourceDockerImage, SourceMetadata: sources.Metadata{DockerImage: &m}},
		})
	}
	if sink.n != 5 {
		t.Errorf("emitted %d findings, want 5", sink.n)
	}
}

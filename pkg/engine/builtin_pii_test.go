package engine

import (
	"net/url"
	"strings"
	"testing"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
	"github.com/plenoai/pleno-dlp/pkg/detectors/anonymize"
	"github.com/plenoai/pleno-dlp/pkg/piiengine/builtin"
	"github.com/plenoai/pleno-dlp/pkg/sources"
)

func TestBuiltinPIIOccurrenceLocations(t *testing.T) {
	for _, encode := range []bool{false, true} {
		value := "李明"
		if encode {
			value = url.PathEscape(value)
		}
		prefix := "This documentation reference is not the labelled value. The two records below should retain their individual local allowlist decisions: " + value + "\n氏名: "
		text := prefix + value + " // pleno-dlp:allow\n氏名: " + value + "\n"
		data := []byte(text)
		for _, chunk := range []*sources.Chunk{
			memoryReaderChunk(data, "contacts.txt"),
			lazyReaderChunk(data, "contacts.txt"),
			{Data: data, SourceType: sources.SourceStdin, SourceMetadata: sources.Metadata{
				Stdin: &sources.StdinMeta{Locations: map[int]sources.LineLocation{
					1: {Path: "docs.txt", Line: 1}, 2: {Path: "contacts.txt", Line: 2}, 3: {Path: "contacts.txt", Line: 3},
				}},
			}},
		} {
			sink := &engineRecordingSink{}
			engine := NewWithDetectors([]detectors.Detector{anonymize.New("builtin", builtin.New())}, Options{Concurrency: 1, NoVerify: true}, sink)
			if err := engine.Run(t.Context(), &stubSource{chunks: []*sources.Chunk{chunk}}); err != nil {
				t.Fatal(err)
			}
			findings := sink.Findings()
			if len(findings) != 2 {
				t.Fatalf("encoded=%t, source=%v, streamed=%t: got %d locations", encode, chunk.SourceType, chunk.Open != nil, len(findings))
			}
			for index, finding := range findings {
				location := finding.Chunk.SourceMetadata.Filesystem
				if location == nil || location.Line != index+2 || location.Path != "contacts.txt" || finding.InlineAllowed != (index == 0) {
					t.Fatalf("encoded=%t, streamed=%t, match %d: %+v, allowed=%t", encode, chunk.Open != nil, index, location, finding.InlineAllowed)
				}
				start := []int{len(prefix), strings.LastIndex(text, value)}[index]
				if finding.RawSpan == nil || *finding.RawSpan != [2]int{start, start + len(value)} {
					t.Fatalf("match %d span = %v, want %d + %d", index, finding.RawSpan, start, len(value))
				}
			}
		}
	}
}

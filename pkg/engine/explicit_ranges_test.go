package engine

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
	"github.com/plenoai/pleno-dlp/pkg/sources"
)

type syntheticRanges func(bool, []byte) ([]detectors.Result, []detectors.ResultPosition)

func (syntheticRanges) Type() detectors.DetectorType { return detectors.AWS }
func (syntheticRanges) Keywords() []string           { return []string{"mark="} }
func (syntheticRanges) FromData(context.Context, bool, []byte) ([]detectors.Result, error) {
	panic("unexpected detector replay")
}

func (detect syntheticRanges) FromDataWithPositions(_ context.Context, verify bool, data []byte) ([]detectors.Result, []detectors.ResultPosition, error) {
	results, positions := detect(verify, data)
	return results, positions, nil
}

func syntheticMarks(_ bool, data []byte) ([]detectors.Result, []detectors.ResultPosition) {
	var results []detectors.Result
	var positions []detectors.ResultPosition
	for offset := 0; offset < len(data); {
		index := bytes.Index(data[offset:], []byte("mark=echo"))
		if index < 0 {
			break
		}
		start := offset + index + len("mark=")
		offset = start + len("echo")
		results = append(results, detectors.Result{DetectorType: detectors.AWS, Raw: data[start:offset]})
		positions = append(positions, detectors.ResultPosition{Start: int64(start), End: int64(offset)})
	}
	return results, positions
}

func scanSynthetic(test *testing.T, detect syntheticRanges, chunk *sources.Chunk) []Finding {
	test.Helper()
	sink := &engineRecordingSink{}
	engine := NewWithDetectors([]detectors.Detector{detect}, Options{NoVerify: true, Concurrency: 1}, sink)
	if err := engine.Run(context.Background(), &bytesSource{chunk}); err != nil {
		test.Fatal(err)
	}
	return sink.Findings()
}

func TestExplicitRangesLocations(test *testing.T) {
	for _, sample := range []struct{ mark, value, source string }{
		{"mark=", "echo", ""},
		{"mark%3D", "%65%63%68%6F", "percent"},
	} {
		prefix := "echo\n" + strings.Repeat(" ", windowStepSize+32) + "\n" + sample.mark
		middle := prefix + sample.value + " // pleno-dlp:allow\n" + sample.mark
		data := []byte(middle + sample.value + "\n" + strings.Repeat(" ", 3*maxWindowSize))
		for _, stream := range []bool{false, true} {
			for _, diff := range []bool{false, true} {
				chunk := memoryReaderChunk(data, "unit")
				if stream {
					chunk = lazyReaderChunk(data, "unit")
				}
				chunk.SourceMetadata.Filesystem.Line = 10
				if diff {
					chunk.SourceType = sources.SourceStdin
					chunk.SourceMetadata = sources.Metadata{Stdin: &sources.StdinMeta{Locations: map[int]sources.LineLocation{
						1: {Path: "decoy", Line: 17}, 3: {Path: "left", Line: 12}, 4: {Path: "right", Line: 13},
					}}}
				}
				findings := scanSynthetic(test, syntheticMarks, chunk)
				if len(findings) != 2 {
					test.Fatalf("stream=%v diff=%v source=%q count=%d", stream, diff, sample.source, len(findings))
				}
				for index, finding := range findings {
					start := []int{len(prefix), len(middle)}[index]
					metadata := finding.Chunk.SourceMetadata.Filesystem
					if finding.RawSpan == nil || *finding.RawSpan != [2]int{start, start + len(sample.value)} || finding.InlineAllowed != (index == 0) || metadata == nil || metadata.Line != 12+index || diff && metadata.Path != []string{"left", "right"}[index] {
						test.Fatalf("stream=%v diff=%v source=%q index=%d span=%v allowed=%v metadata=%+v", stream, diff, sample.source, index, finding.RawSpan, finding.InlineAllowed, metadata)
					}
					if string(finding.Result.Raw) != "echo" || finding.Result.ExtraData["decoded_from"] != sample.source || stream && (finding.Chunk.Data != nil || finding.Chunk.Open != nil) {
						test.Fatal("incorrect result ownership or variant")
					}
				}
			}
		}
	}
}

func TestExplicitRangesRejectInvalid(test *testing.T) {
	data := []byte("echo // pleno-dlp:allow\nmark=echo")
	for _, positions := range [][]detectors.ResultPosition{
		nil, {{Start: 0, End: 4}, {Start: 0, End: 4}}, {{Start: -1, End: 3}}, {{Start: 4, End: 4}}, {{Start: 4, End: 2}},
		{{Start: 0, End: 1 << 62}}, {{Start: 1, End: 5}}, {{Start: 0, End: 4, Source: []byte("else")}},
	} {
		detect := func(_ bool, _ []byte) ([]detectors.Result, []detectors.ResultPosition) {
			return []detectors.Result{{DetectorType: detectors.AWS, Raw: []byte("echo")}}, positions
		}
		for _, chunk := range []*sources.Chunk{memoryReaderChunk(data, "unit"), lazyReaderChunk(data, "unit")} {
			findings := scanSynthetic(test, detect, chunk)
			if len(findings) != 1 || findings[0].RawSpan != nil || findings[0].InlineAllowed || sourceLine(findings[0].Chunk) != 1 {
				test.Fatalf("invalid positions used: %+v", positions)
			}
		}
	}
}

func TestExplicitRangesNormalizedSource(test *testing.T) {
	data := []byte("echo // pleno-dlp:allow\nmark=other")
	detect := func(_ bool, window []byte) ([]detectors.Result, []detectors.ResultPosition) {
		end := int64(len(window))
		return []detectors.Result{{DetectorType: detectors.AWS, Raw: []byte("echo")}}, []detectors.ResultPosition{{Start: end - 5, End: end, Source: []byte("other")}}
	}
	for _, chunk := range []*sources.Chunk{memoryReaderChunk(data, "unit"), lazyReaderChunk(data, "unit")} {
		findings := scanSynthetic(test, detect, chunk)
		if len(findings) != 1 || findings[0].RawSpan == nil || *findings[0].RawSpan != [2]int{len(data) - 5, len(data)} || findings[0].InlineAllowed || sourceLine(findings[0].Chunk) != 2 {
			test.Fatal("normalized bytes took precedence over original span")
		}
	}
}

func TestExplicitRangesBatchBoundary(test *testing.T) {
	data := bytes.Repeat([]byte("mark=echo\n"), streamFindingBatchLimit+3)
	for _, chunk := range []*sources.Chunk{memoryReaderChunk(data, "unit"), lazyReaderChunk(data, "unit")} {
		findings := scanSynthetic(test, syntheticMarks, chunk)
		if len(findings) != streamFindingBatchLimit+3 {
			test.Fatalf("count=%d", len(findings))
		}
		for index, finding := range findings {
			if finding.RawSpan == nil || finding.RawSpan[0] != index*10+5 || sourceLine(finding.Chunk) != index+1 {
				test.Fatalf("incorrect position at %d", index)
			}
		}
	}
}

func TestExplicitRangesAcrossWindowEdge(test *testing.T) {
	prefix := strings.Repeat(" ", maxWindowSize-20)
	data := []byte(prefix + "mark=echo" + strings.Repeat(" ", 40) + " // pleno-dlp:allow\nmark=echo\n")
	for _, chunk := range []*sources.Chunk{memoryReaderChunk(data, "unit"), lazyReaderChunk(data, "unit")} {
		findings := scanSynthetic(test, syntheticMarks, chunk)
		if len(findings) != 2 || !findings[0].InlineAllowed || findings[1].InlineAllowed || findings[0].RawSpan == nil || findings[0].RawSpan[0] != len(prefix)+5 {
			test.Fatal("window boundary lost inline context or duplicated an occurrence")
		}
	}
}

func TestExplicitRangesLateContext(test *testing.T) {
	prefix := strings.Repeat(" ", maxWindowSize-20)
	data := []byte(prefix + "mark=echo" + strings.Repeat(" ", 40) + "finish\n")
	detect := func(verify bool, input []byte) ([]detectors.Result, []detectors.ResultPosition) {
		if !bytes.Contains(input, []byte("finish")) {
			return nil, nil
		}
		return syntheticMarks(verify, input)
	}
	for _, chunk := range []*sources.Chunk{memoryReaderChunk(data, "unit"), lazyReaderChunk(data, "unit")} {
		findings := scanSynthetic(test, detect, chunk)
		if len(findings) != 1 || findings[0].RawSpan == nil || findings[0].RawSpan[0] != len(prefix)+5 {
			test.Fatal("a new match was dropped from the leading overlap")
		}
	}
}

type cancelingRangeSource struct {
	bytesSource
	cancel         context.CancelCauseFunc
	cause, failure error
}

func (source *cancelingRangeSource) Chunks(context.Context, chan<- *sources.Chunk) error {
	source.cancel(source.cause)
	return source.failure
}

func TestScanRunErrorIncludesCancellation(test *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	source := &cancelingRangeSource{cancel: cancel, cause: errors.New("stop"), failure: errors.New("source failure")}
	engine := NewWithDetectors(nil, Options{Concurrency: 1}, &engineRecordingSink{})
	_, err := engine.RunWithStats(ctx, source)
	if !errors.Is(err, context.Canceled) || !errors.Is(err, source.cause) || !errors.Is(err, source.failure) {
		test.Fatalf("run error: %v", err)
	}
	engine.runGate <- struct{}{}
	_, err = engine.RunWithStats(ctx, source)
	<-engine.runGate
	if !errors.Is(err, context.Canceled) || !errors.Is(err, source.cause) || errors.Is(err, source.failure) {
		test.Fatalf("gate error: %v", err)
	}
}

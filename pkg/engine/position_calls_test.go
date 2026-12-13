package engine

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
)

type syntheticRangeVerifier struct{ syntheticRanges }

func (syntheticRangeVerifier) Verify(context.Context, string) (bool, error) {
	panic("unexpected standalone verification")
}
func (syntheticRangeVerifier) VerificationCacheCanStoreVerdicts() bool { return true }
func (syntheticRangeVerifier) VerificationCacheUsesFullInput() bool    { return false }

func TestPositionCallsMatchReturnedSlice(test *testing.T) {
	var calls []bool
	detector := syntheticRangeVerifier{func(verify bool, data []byte) ([]detectors.Result, []detectors.ResultPosition) {
		calls = append(calls, verify)
		raw := []byte("echo")
		start := bytes.Index(data, raw)
		if verify {
			start = bytes.LastIndex(data, raw)
		}
		return []detectors.Result{{DetectorType: detectors.AWS, Raw: raw, Verified: verify}}, []detectors.ResultPosition{{Start: int64(start), End: int64(start + len(raw))}}
	}}
	sink := &engineRecordingSink{}
	engine := NewWithDetectors([]detectors.Detector{detector}, Options{Concurrency: 1}, sink)
	for _, text := range []string{"echo\nmark=echo", "mark=echo\necho"} {
		engine.scanChunkLeaf(context.Background(), memoryReaderChunk([]byte(text), "unit"), "")
	}
	stats := engine.AggregateStats()
	if !slices.Equal(calls, []bool{false, true, false}) || stats.VerifiedDetectorCalls != 1 || stats.VerificationCacheHits != 1 || stats.VerifiedPassesSaved != 1 {
		test.Fatalf("calls=%v stats=%+v", calls, stats)
	}
	findings := sink.Findings()
	if len(findings) != 2 {
		test.Fatalf("count=%d", len(findings))
	}
	for index, start := range []int{10, 5} {
		finding := findings[index]
		if !finding.Result.Verified || finding.RawSpan == nil || *finding.RawSpan != [2]int{start, start + 4} {
			test.Fatalf("index=%d verified=%v span=%v", index, finding.Result.Verified, finding.RawSpan)
		}
	}
}

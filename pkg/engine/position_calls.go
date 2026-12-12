package engine

import (
	"context"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
)

type dataPositionDetector interface {
	FromDataWithPositions(context.Context, bool, []byte) ([]detectors.Result, []detectors.ResultPosition, error)
}

type positionedDetectorCall struct {
	detectors.Detector
	positioned dataPositionDetector
	results    []detectors.Result
	positions  []detectors.ResultPosition
}

func (call *positionedDetectorCall) FromData(ctx context.Context, verify bool, data []byte) ([]detectors.Result, error) {
	results, positions, err := call.positioned.FromDataWithPositions(ctx, verify, data)
	call.results, call.positions = results, positions
	return results, err
}

func (engine *Engine) fromDataWithPositions(ctx context.Context, detector detectors.Detector, positioned dataPositionDetector, detectorIndex int, data []byte) ([]detectors.Result, []detectors.ResultPosition, error) {
	call := positionedDetectorCall{Detector: detector, positioned: positioned}
	results, err := engine.fromData(ctx, &call, detectorIndex, data)
	if len(results) > 0 && len(results) == len(call.results) && &results[0] == &call.results[0] {
		return results, call.positions, err
	}
	return results, nil, err
}

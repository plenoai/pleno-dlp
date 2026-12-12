package piiengine

import (
	"context"
	"io"
)

type Analyzer interface {
	Analyze(ctx context.Context, text, language string) ([]Finding, error)
}

type ReaderAnalyzer interface {
	Analyzer
	AnalyzeReader(ctx context.Context, reader io.ReaderAt, size int64) ([]Finding, error)
}

type Finding struct {
	EntityType string  `json:"entity_type"`
	Start      int     `json:"start"`
	End        int     `json:"end"`
	Score      float64 `json:"score"`
	Text       string  `json:"text"`
}

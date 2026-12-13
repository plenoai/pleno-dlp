package builtin

import (
	"context"
	"strings"

	"github.com/plenoai/pleno-dlp/pkg/piiengine"
)

func (engine *Engine) AnalyzeForRedaction(ctx context.Context, text string) ([]piiengine.Finding, error) {
	normalized := strings.ReplaceAll(text, "\x00", " ")
	findings, err := engine.analyzeReader(ctx, strings.NewReader(normalized), int64(len(normalized)), true)
	if err == nil && normalized != text {
		for index := range findings {
			finding := &findings[index]
			finding.Text = text[finding.Start:finding.End]
		}
	}
	return findings, err
}

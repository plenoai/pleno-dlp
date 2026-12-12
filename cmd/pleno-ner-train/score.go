package main

import "github.com/plenoai/pleno-dlp/pkg/piiengine/sequence"

type metrics struct {
	TP        int     `json:"tp"`
	FP        int     `json:"fp"`
	FN        int     `json:"fn"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
}

func (counts *metrics) calculate() {
	counts.Precision = float64(counts.TP) / float64(max(1, counts.TP+counts.FP))
	counts.Recall = float64(counts.TP) / float64(max(1, counts.TP+counts.FN))
	counts.F1 = float64(2*counts.TP) / float64(max(1, 2*counts.TP+counts.FP+counts.FN))
}

type report struct {
	Epoch   int                 `json:"epoch"`
	Overall metrics             `json:"dev_micro"`
	ByLabel map[string]*metrics `json:"dev_by_label"`
}

func countSpans(counts map[string]*metrics, expected, predicted []sequence.Span) {
	remaining := make(map[sequence.Span]struct{}, len(expected))
	for _, span := range expected {
		remaining[span] = struct{}{}
	}
	for _, span := range predicted {
		if _, ok := remaining[span]; ok {
			counts[span.Label].TP++
			delete(remaining, span)
		} else {
			counts[span.Label].FP++
		}
	}
	for span := range remaining {
		counts[span.Label].FN++
	}
}

func evaluate(epoch int, dev []sequence.Example, predict func(string) ([]sequence.Span, error)) (report, error) {
	result := report{Epoch: epoch, ByLabel: make(map[string]*metrics)}
	for _, label := range sequence.Labels() {
		result.ByLabel[label] = &metrics{}
	}
	for _, example := range dev {
		predicted, err := predict(example.Text)
		if err != nil {
			return report{}, err
		}
		countSpans(result.ByLabel, example.Entities, predicted)
	}
	for _, counts := range result.ByLabel {
		counts.calculate()
		result.Overall.TP += counts.TP
		result.Overall.FP += counts.FP
		result.Overall.FN += counts.FN
	}
	result.Overall.calculate()
	return result, nil
}

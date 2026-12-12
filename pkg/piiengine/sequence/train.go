package sequence

import (
	"errors"
	"math"
	"math/rand/v2"
	"slices"
	"unicode/utf8"
)

const (
	MaxCorpusRunes = 1 << 24
	MaxEpochs      = 16
)

type Example struct {
	Text     string
	Entities []Span
}

func Labels() [len(labels)]string {
	return labels
}

func (example Example) Validate() error {
	length, err := textLength(example.Text)
	if err != nil {
		return err
	}
	if length == 0 {
		return errors.New("sequence: empty example")
	}
	end := 0
	for _, span := range example.Entities {
		if !slices.Contains(labels[:], span.Label) {
			return errors.New("sequence: unsupported label")
		}
		if span.Start < end || span.Start >= span.End || span.End > length {
			return errors.New("sequence: invalid or overlapping spans")
		}
		end = span.End
	}
	return nil
}

func encode(gold []uint8, spans []Span) {
	clear(gold)
	for _, span := range spans {
		begin := uint8(1 + 2*slices.Index(labels[:], span.Label))
		gold[span.Start] = begin
		for pos := span.Start + 1; pos < span.End; pos++ {
			gold[pos] = begin + 1
		}
	}
}

type perceptron struct {
	current []row[int64]
	delayed []row[int64]
	steps   int64
}

func (learner *perceptron) change(key int, tag uint8, delta int64) {
	learner.current[key][tag] += delta
	learner.delayed[key][tag] += learner.steps * delta
}

func (learner *perceptron) update(work *scratch, gold []uint8) {
	wantFrom, gotFrom := beginRow, beginRow
	for pos, got := range work.path {
		want := gold[pos]
		if want != got {
			for _, key := range features(work.items, pos) {
				learner.change(int(key), want, 1)
				learner.change(int(key), got, -1)
			}
		}
		if want != got || wantFrom != gotFrom {
			learner.change(wantFrom, want, 1)
			learner.change(gotFrom, got, -1)
		}
		wantFrom, gotFrom = featureRows+int(want), featureRows+int(got)
	}
	last := len(gold) - 1
	if gold[last] != work.path[last] {
		learner.change(endRow, gold[last], 1)
		learner.change(endRow, work.path[last], -1)
	}
	learner.steps++
}

func (learner *perceptron) averaged() *Model {
	var peak int64
	for key, weights := range learner.current {
		for tag, weight := range weights {
			total := weight*learner.steps - learner.delayed[key][tag]
			peak = max(peak, total, -total)
		}
	}
	scale := float64(math.MaxInt16) / float64(max(peak, 1))
	model := &Model{weights: make([]row[int16], rowCount)}
	for key, weights := range learner.current {
		for tag, weight := range weights {
			total := weight*learner.steps - learner.delayed[key][tag]
			model.weights[key][tag] = int16(math.Round(float64(total) * scale))
		}
	}
	return model
}

func Train(examples []Example, epochs int, evaluate func(epoch int, model *Model) error) error {
	if len(examples) == 0 || epochs < 1 || epochs > MaxEpochs || evaluate == nil {
		return errors.New("sequence: invalid training parameters")
	}
	total, longest, positives := 0, 0, 0
	for _, example := range examples {
		if err := example.Validate(); err != nil {
			return err
		}
		length := utf8.RuneCountInString(example.Text)
		total += length
		if total > MaxCorpusRunes {
			return errors.New("sequence: training corpus too large")
		}
		longest = max(longest, length)
		positives += len(example.Entities)
	}
	if positives == 0 {
		return errors.New("sequence: no annotated training spans")
	}
	learner := perceptron{current: make([]row[int64], rowCount), delayed: make([]row[int64], rowCount)}
	order := make([]int, len(examples))
	for index := range order {
		order[index] = index
	}
	random := rand.New(rand.NewPCG(1, 2))
	gold := make([]uint8, longest)
	var work scratch
	for epoch := 1; epoch <= epochs; epoch++ {
		random.Shuffle(len(order), func(first, second int) {
			order[first], order[second] = order[second], order[first]
		})
		for _, index := range order {
			example := examples[index]
			length := utf8.RuneCountInString(example.Text)
			work.prepare(example.Text, length)
			encode(gold[:length], example.Entities)
			decode(&work, learner.current)
			learner.update(&work, gold[:length])
		}
		if err := evaluate(epoch, learner.averaged()); err != nil {
			return err
		}
	}
	return nil
}

package sequence

import (
	"errors"
	"unicode/utf8"
)

var labels = [...]string{"PERSON", "ADDRESS", "ORGANIZATION", "BANK_ACCOUNT", "DATE_OF_BIRTH"}

const (
	MaxRunes = 32768
	tagCount = 1 + 2*len(labels)
	beginRow = featureRows + tagCount
	endRow   = beginRow + 1
	rowCount = endRow + 1
)

var (
	ErrTextTooLong = errors.New("sequence: text exceeds the code point limit")
	ErrInvalidUTF8 = errors.New("sequence: invalid UTF-8")
	ErrModel       = errors.New("sequence: invalid model")
)

type Span struct {
	Label string `json:"label"`
	Start int    `json:"start"`
	End   int    `json:"end"`
}

type row[Weight int16 | int64] [tagCount]Weight

type Model struct {
	weights []row[int16]
}

type scratch struct {
	items []symbol
	back  [][tagCount]uint8
	path  []uint8
}

func textLength(text string) (int, error) {
	if len(text) > MaxRunes*utf8.UTFMax {
		return 0, ErrTextTooLong
	}
	if !utf8.ValidString(text) {
		return 0, ErrInvalidUTF8
	}
	length := utf8.RuneCountInString(text)
	if length > MaxRunes {
		return 0, ErrTextTooLong
	}
	return length, nil
}

func (work *scratch) prepare(text string, length int) {
	if cap(work.path) < length {
		work.items = make([]symbol, 0, length+2*padding)
		work.back = make([][tagCount]uint8, length)
		work.path = make([]uint8, length)
	}
	work.items = symbolize(work.items, text)
	work.back, work.path = work.back[:length], work.path[:length]
}

func decode[Weight int16 | int64](work *scratch, weights []row[Weight]) {
	var scores row[int64]
	for pos := range work.path {
		var current row[int64]
		for _, key := range features(work.items, pos) {
			values := &weights[key]
			for tag, weight := range values {
				current[tag] += int64(weight)
			}
		}
		for tag := range tagCount {
			inside := tag > 0 && tag%2 == 0
			if pos == 0 {
				if inside {
					current[tag] = -1 << 60
				} else {
					current[tag] += int64(weights[beginRow][tag])
				}
				continue
			}
			first, stop := 0, tagCount
			if inside {
				first, stop = tag-1, tag+1
			}
			best := first
			value := scores[first] + int64(weights[featureRows+first][tag])
			for from := first + 1; from < stop; from++ {
				candidate := scores[from] + int64(weights[featureRows+from][tag])
				if candidate > value {
					value, best = candidate, from
				}
			}
			current[tag] += value
			work.back[pos][tag] = uint8(best)
		}
		scores = current
	}
	best := 0
	for tag := range tagCount {
		if scores[tag]+int64(weights[endRow][tag]) > scores[best]+int64(weights[endRow][best]) {
			best = tag
		}
	}
	for pos := len(work.path) - 1; pos >= 0; pos-- {
		work.path[pos] = uint8(best)
		best = int(work.back[pos][best])
	}
}

func spans(path []uint8) []Span {
	count := 0
	for _, tag := range path {
		count += int(tag & 1)
	}
	if count == 0 {
		return nil
	}
	result := make([]Span, 0, count)
	for pos, tag := range path {
		switch {
		case tag == 0:
		case tag%2 == 1:
			result = append(result, Span{Label: labels[tag/2], Start: pos, End: pos + 1})
		default:
			result[len(result)-1].End++
		}
	}
	return result
}

func (model *Model) Analyze(text string) ([]Span, error) {
	if model == nil || len(model.weights) != rowCount {
		return nil, ErrModel
	}
	length, err := textLength(text)
	if err != nil || length == 0 {
		return nil, err
	}
	var work scratch
	work.prepare(text, length)
	decode(&work, model.weights)
	return spans(work.path), nil
}

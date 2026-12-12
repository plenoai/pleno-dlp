package sequence

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
)

func manualModel() *Model {
	model := &Model{weights: make([]row[int16], rowCount)}
	items := symbolize(nil, "青空Q\u0301山川")
	for pos, tag := range []int{1, 2, 5, 6, 3, 3} {
		model.weights[features(items, pos)[18]][tag] = 100
	}
	return model
}

func TestUnicodeSpansConcurrent(t *testing.T) {
	model := manualModel()
	want := []Span{{"PERSON", 1, 3}, {"ORGANIZATION", 4, 6}, {"ADDRESS", 6, 7}, {"ADDRESS", 7, 8}}
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 50 {
				got, err := model.Analyze("🧪青空 Q\u0301山川")
				if err != nil || !slices.Equal(got, want) {
					t.Errorf("Analyze = %v, %v; want %v", got, err, want)
					return
				}
			}
		})
	}
	workers.Wait()
}

func TestConstrainedViterbi(t *testing.T) {
	model := &Model{weights: make([]row[int16], rowCount)}
	model.weights[beginRow][2] = 32767
	model.weights[featureRows][2] = 32767
	model.weights[featureRows+3][2] = 32767
	model.weights[beginRow][0] = 10
	model.weights[featureRows+1][2] = 6
	model.weights[endRow][2] = 5
	for text, want := range map[string][]Span{"a": nil, "ab": {{"PERSON", 0, 2}}} {
		got, err := model.Analyze(text)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("Analyze(%q) = %v, %v; want %v", text, got, err, want)
		}
	}
}

func TestEncoding(t *testing.T) {
	example := Example{Text: "a📎bcd文字efg", Entities: []Span{
		{"PERSON", 0, 1}, {"ADDRESS", 2, 4}, {"ORGANIZATION", 4, 6},
		{"BANK_ACCOUNT", 6, 8}, {"DATE_OF_BIRTH", 8, 10},
	}}
	if err := example.Validate(); err != nil {
		t.Fatal(err)
	}
	path := make([]uint8, 10)
	encode(path, example.Entities)
	if !slices.Equal(path, []uint8{1, 0, 3, 4, 5, 6, 7, 8, 9, 10}) || !slices.Equal(spans(path), example.Entities) {
		t.Fatalf("incorrect BIO path: %v", path)
	}
}

func TestWordContext(t *testing.T) {
	items := symbolize(nil, "A: Bob １２\n名 ア")
	name, number := items[padding+3], items[padding+7]
	if name.before != 'a' || name.after != number.word || number.before != name.word {
		t.Fatal("word context lost across separators")
	}
	if number.after != items[len(items)-1].char || items[padding+10].before != items[0].char {
		t.Fatal("word context crossed a newline")
	}
	if number.word != symbolize(nil, "34")[padding].word || name.word != symbolize(nil, "bob")[padding].word {
		t.Fatal("digit or case folding mismatch")
	}
}

func TestAnalyzeBounds(t *testing.T) {
	model := &Model{weights: make([]row[int16], rowCount)}
	for text, want := range map[string]error{
		"": nil, "\xff": ErrInvalidUTF8, strings.Repeat("🧪", MaxRunes): nil,
		strings.Repeat("a", MaxRunes+1): ErrTextTooLong, strings.Repeat("🧪", MaxRunes+1): ErrTextTooLong,
	} {
		got, err := model.Analyze(text)
		if !errors.Is(err, want) || len(got) != 0 {
			t.Fatalf("input bytes %d: got %d spans, %v; want %v", len(text), len(got), err, want)
		}
	}
	if _, err := new(Model).Analyze("a"); !errors.Is(err, ErrModel) {
		t.Fatal("accepted an uninitialized model")
	}
}

func TestModelFormat(t *testing.T) {
	model := manualModel()
	model.weights[beginRow][2] = -32768
	model.weights[endRow][9] = 32767
	data, err := model.MarshalBinary()
	if err != nil || len(data) != ModelBytes || ModelBytes >= 3000000 {
		t.Fatalf("invalid model size %d: %v", len(data), err)
	}
	loaded, err := Load(bytes.NewReader(data))
	if err != nil || !slices.Equal(loaded.weights, model.weights) {
		t.Fatalf("weights did not round trip: %v", err)
	}
	reject := func(reader io.Reader) {
		t.Helper()
		if _, err := Load(reader); !errors.Is(err, ErrModel) {
			t.Fatalf("invalid model not rejected: %v", err)
		}
	}
	reject(bytes.NewReader(data[:3]))
	reject(bytes.NewReader(data[:len(data)-1]))
	extra := strings.NewReader("extra")
	reject(io.MultiReader(bytes.NewReader(data), extra))
	if extra.Len() != 4 {
		t.Fatal("loader read past model size plus one byte")
	}
	data[len(magic)] ^= 1
	reject(bytes.NewReader(data))
	data[len(magic)-1]++
	digest := sha256.Sum256(data[:len(data)-sha256.Size])
	copy(data[len(data)-sha256.Size:], digest[:])
	reject(bytes.NewReader(data))
}

func BenchmarkAnalyze(b *testing.B) {
	model := manualModel()
	text := strings.Repeat("🧪青空 Q\u0301山川", 64)
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := model.Analyze(text); err != nil {
			b.Fatal(err)
		}
	}
}

package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/plenoai/pleno-dlp/pkg/piiengine/sequence"
)

const usage = `usage: ner-train -train train.json -dev dev.json [-test test.json] -out model.bin [-epochs 8] [-compress]
       ner-train -audit -train train.json -dev dev.json [-test test.json]
       ner-train -split pool.json -train train.json -dev dev.json -test test.json
       all modes: [-min-negatives 32] [-min-contexts 8]`

var errAudit = errors.New("corpus audit failed; see violations in the audit report")

func publish(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".ner-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	if closed := file.Close(); err != nil || closed != nil {
		return errors.New("cannot write model")
	}
	return os.Link(file.Name(), path)
}

func unused(paths ...string) bool {
	for _, path := range paths {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

// partition writes template-disjoint train, dev and test files from one pool,
// and only when the resulting splits pass the audit.
func partition(encoder *json.Encoder, pool string, paths [3]string, limits sequence.AuditLimits) error {
	if !unused(paths[:]...) {
		return errors.New("output path must be new")
	}
	examples, err := loadCorpus(pool)
	if err != nil {
		return fmt.Errorf("split: %w", err)
	}
	splits, duplicates, err := sequence.Partition(examples)
	if err != nil {
		return err
	}
	audit, err := sequence.Audit(splits, limits)
	if err != nil {
		return err
	}
	if err := encoder.Encode(map[string]any{"audit": audit, "duplicate_texts_dropped": duplicates}); err != nil {
		return err
	}
	if len(audit.Violations) != 0 {
		return errAudit
	}
	for index, split := range splits {
		records := make([]record, len(split.Examples))
		for slot, example := range split.Examples {
			records[slot] = record{Text: example.Text, Entities: append([]sequence.Span{}, example.Entities...)}
		}
		data, err := json.Marshal(records)
		if err != nil || publish(paths[index], data) != nil {
			return errors.New("failed to publish split without overwriting existing files")
		}
	}
	return nil
}

func run(args []string, output io.Writer) error {
	flags := flag.NewFlagSet("ner-train", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	trainPath := flags.String("train", "", "training JSON")
	devPath := flags.String("dev", "", "validation JSON")
	testPath := flags.String("test", "", "synthetic test JSON, audited but never scored")
	poolPath := flags.String("split", "", "pool JSON to partition into new train, dev and test files")
	auditOnly := flags.Bool("audit", false, "audit the splits without training")
	modelPath := flags.String("out", "", "new model file")
	compress := flags.Bool("compress", false, "store a lossless PLNC v1 archive")
	epochs := flags.Int("epochs", 8, "training epochs")
	var limits sequence.AuditLimits
	flags.IntVar(&limits.Negatives, "min-negatives", 32, "independent negatives per language and split")
	flags.IntVar(&limits.Contexts, "min-contexts", 8, "PERSON and ADDRESS contexts per language and split")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		_, err = fmt.Fprintln(output, usage)
		return err
	} else if err != nil || flags.NArg() != 0 || *trainPath == "" || *devPath == "" || *epochs < 1 || *epochs > sequence.MaxEpochs ||
		limits.Negatives < 1 || limits.Contexts < 1 || (*modelPath == "") != (*auditOnly || *poolPath != "") ||
		(*poolPath != "" && (*auditOnly || *testPath == "")) {
		return errors.New(usage)
	}
	encoder := json.NewEncoder(output)
	if *poolPath != "" {
		return partition(encoder, *poolPath, [3]string{*trainPath, *devPath, *testPath}, limits)
	}
	if !*auditOnly && !unused(*modelPath) {
		return errors.New("output path must be new")
	}
	training, err := loadCorpus(*trainPath)
	if err != nil {
		return fmt.Errorf("train: %w", err)
	}
	dev, err := loadCorpus(*devPath)
	if err != nil {
		return fmt.Errorf("dev: %w", err)
	}
	splits := []sequence.Split{{Name: "train", Examples: training}, {Name: "dev", Examples: dev}}
	if *testPath != "" {
		test, err := loadCorpus(*testPath)
		if err != nil {
			return fmt.Errorf("test: %w", err)
		}
		splits = append(splits, sequence.Split{Name: "test", Examples: test})
	}
	audit, err := sequence.Audit(splits, limits)
	if err != nil {
		return err
	}
	if err := encoder.Encode(map[string]any{"audit": audit}); err != nil {
		return err
	}
	if len(audit.Violations) != 0 {
		return errAudit
	}
	if *auditOnly {
		return nil
	}
	var best *sequence.Model
	var selected report
	err = sequence.Train(training, *epochs, func(epoch int, model *sequence.Model) error {
		result, err := evaluate(epoch, dev, model.Analyze)
		if err != nil {
			return err
		}
		if best == nil || result.Overall.F1 > selected.Overall.F1 {
			best, selected = model, result
		}
		return encoder.Encode(result)
	})
	if err != nil {
		return err
	}
	marshal := best.MarshalBinary
	if *compress {
		marshal = best.MarshalCompressed
	}
	data, err := marshal()
	if err != nil {
		return err
	}
	if err := publish(*modelPath, data); err != nil {
		return errors.New("failed to publish model without overwriting existing files")
	}
	return encoder.Encode(map[string]any{
		"selected_epoch": selected.Epoch, "dev_micro": selected.Overall,
		"train_examples": len(training), "dev_examples": len(dev),
		"model_bytes": len(data), "sha256": fmt.Sprintf("%x", sha256.Sum256(data)),
	})
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

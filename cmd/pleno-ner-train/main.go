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

const usage = "usage: ner-train -train train.json -dev dev.json -out model.bin [-epochs 8] [-compress]"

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

func run(args []string, output io.Writer) error {
	flags := flag.NewFlagSet("ner-train", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	trainPath := flags.String("train", "", "training JSON")
	devPath := flags.String("dev", "", "validation JSON")
	modelPath := flags.String("out", "", "new model file")
	compress := flags.Bool("compress", false, "store a lossless PLNC v1 archive")
	epochs := flags.Int("epochs", 8, "training epochs")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		_, err = fmt.Fprintln(output, usage)
		return err
	} else if err != nil || flags.NArg() != 0 || *trainPath == "" || *devPath == "" || *modelPath == "" || *epochs < 1 || *epochs > sequence.MaxEpochs {
		return errors.New(usage)
	}
	if _, err := os.Lstat(*modelPath); !errors.Is(err, os.ErrNotExist) {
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
	seen := make(map[string]struct{}, len(training))
	for _, example := range training {
		seen[example.Text] = struct{}{}
	}
	for _, example := range dev {
		if _, exists := seen[example.Text]; exists {
			return errors.New("train and dev contain identical text")
		}
	}
	encoder := json.NewEncoder(output)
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

package stdin

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/plenoai/pleno-dlp/pkg/sources"
)

func TestStdinCanceledBeforeRead(test *testing.T) {
	reader := strings.NewReader("abcde")
	source := &Source{cfg: Config{MaxBytes: 3}, reader: reader}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := source.Chunks(ctx, nil); err != ctx.Err() {
		test.Fatalf("pre-canceled Chunks returned %v, want ctx.Err()", err)
	}
	if int64(reader.Len()) != reader.Size() || source.IncrementalState() != nil {
		test.Fatal("pre-canceled Chunks consumed input or advanced state")
	}
}

func TestStdinCanceledDuringHandoff(test *testing.T) {
	for _, scenario := range []struct {
		name      string
		input     string
		remaining int
		readErr   error
	}{
		{name: "exact limit", input: "abc"},
		{name: "overflow", input: "abcde", remaining: 1, readErr: errStdinTruncated},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			synctest.Test(test, func(test *testing.T) {
				reader := strings.NewReader(scenario.input)
				source := &Source{cfg: Config{MaxBytes: 3}, reader: reader}
				ctx, cancel := context.WithCancelCause(context.Background())
				defer cancel(nil)
				blocked := make(chan *sources.Chunk)
				result := make(chan error, 1)
				go func() { result <- source.Chunks(ctx, blocked) }()
				synctest.Wait()
				if len(result) != 0 || reader.Len() != scenario.remaining || source.IncrementalState() == nil {
					test.Fatal("expected pending handoff after bounded read and state update")
				}
				cause := errors.New("handoff canceled by caller")
				cancel(cause)
				err := <-result
				if !errors.Is(err, ctx.Err()) || errors.Is(err, cause) {
					test.Fatalf("expected cancellation without caller cause, got %v", err)
				}
				if scenario.readErr == nil && err != ctx.Err() {
					test.Fatalf("expected unwrapped ctx.Err(), got %v", err)
				}
				if scenario.readErr != nil && !errors.Is(err, scenario.readErr) {
					test.Fatalf("expected truncation alongside cancellation, got %v", err)
				}
				output := make(chan *sources.Chunk, 1)
				if err := source.Chunks(context.Background(), output); err != scenario.readErr {
					test.Fatalf("successful handoff returned %v, want %v", err, scenario.readErr)
				}
				if len(output) != 1 || string((<-output).Data) != "abc" || reader.Len() != scenario.remaining {
					test.Fatal("successful handoff did not reuse the bounded input")
				}
			})
		})
	}
}

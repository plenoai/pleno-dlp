//go:build js && wasm

// Command pleno-dlp-wasm is the js/wasm build of the scanner. It backs the
// website playground and the bindings/wasm package:
//
//	GOOS=js GOARCH=wasm go build -o pleno-dlp.wasm ./cmd/pleno-dlp-wasm
//
// It installs globalThis.plenoDLP with functions that exchange JSON strings:
// info() and scan(text), which returns a Promise, for the playground; and
// redact(text, options) and redactJSON(document, options), which answer
// synchronously with {"ok": RedactResult} or {"error": message}. Every call
// is offline and never verifies.
package main

import (
	"context"
	"encoding/json"
	"strings"
	"syscall/js"

	"github.com/plenoai/pleno-dlp/pkg/dlp"
	"github.com/plenoai/pleno-dlp/pkg/dlp/playground"
)

func encode(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		return `{"error":"internal"}`
	}
	return string(data)
}

func scan(_ js.Value, args []js.Value) any {
	text := ""
	if len(args) > 0 && args[0].Type() == js.TypeString {
		text = args[0].String()
	}
	// The scan runs on its own goroutine: a js.Func callback must not block,
	// and the engine's goroutines need the event loop to make progress.
	executor := js.FuncOf(func(_ js.Value, settle []js.Value) any {
		go func() {
			result, err := playground.Scan(context.Background(), text)
			if err != nil {
				settle[1].Invoke(js.Global().Get("Error").New(err.Error()))
				return
			}
			settle[0].Invoke(encode(result))
		}()
		return nil
	})
	promise := js.Global().Get("Promise").New(executor)
	executor.Release()
	return promise
}

// redact answers synchronously: some hosts, such as edge isolates, tie timers
// and promises to one request, while the instance outlives it. The scan's
// goroutines only wait on each other, so they finish inside the callback.
func redact(run func(context.Context, string, dlp.RedactOptions) (dlp.RedactResult, error)) js.Func {
	return js.FuncOf(func(_ js.Value, args []js.Value) (reply any) {
		defer func() {
			if recover() != nil {
				reply = `{"error":"internal"}`
			}
		}()
		fail := func(message string) any { return encode(map[string]string{"error": message}) }
		if len(args) == 0 || args[0].Type() != js.TypeString {
			return fail("the input must be a string")
		}
		var opts dlp.RedactOptions
		if len(args) > 1 && args[1].Type() == js.TypeString {
			dec := json.NewDecoder(strings.NewReader(args[1].String()))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&opts); err != nil {
				return fail("invalid options")
			}
		}
		result, err := run(context.Background(), args[0].String(), opts)
		if err != nil {
			return fail(err.Error())
		}
		return encode(map[string]any{"ok": result})
	})
}

func main() {
	api := js.Global().Get("Object").New()
	api.Set("info", js.FuncOf(func(js.Value, []js.Value) any { return encode(playground.Describe()) }))
	api.Set("scan", js.FuncOf(scan))
	api.Set("redact", redact(dlp.Redact))
	api.Set("redactJSON", redact(func(ctx context.Context, document string, opts dlp.RedactOptions) (dlp.RedactResult, error) {
		return dlp.RedactJSON(ctx, []byte(document), opts)
	}))
	js.Global().Set("plenoDLP", api)
	select {}
}

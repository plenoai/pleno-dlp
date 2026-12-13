//go:build js && wasm

// Command pleno-dlp-wasm is the browser build of the scanner behind the
// website playground:
//
//	GOOS=js GOARCH=wasm go build -o pleno-dlp.wasm ./cmd/pleno-dlp-wasm
//
// It installs globalThis.plenoDLP with two functions that exchange JSON
// strings: info() and scan(text), which returns a Promise. Scans are offline
// and never verify; see pkg/dlp/playground.
package main

import (
	"context"
	"encoding/json"
	"syscall/js"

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

func main() {
	api := js.Global().Get("Object").New()
	api.Set("info", js.FuncOf(func(js.Value, []js.Value) any { return encode(playground.Describe()) }))
	api.Set("scan", js.FuncOf(scan))
	js.Global().Set("plenoDLP", api)
	select {}
}

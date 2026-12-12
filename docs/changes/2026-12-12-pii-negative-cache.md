Owners: core-engineer, qa

Skip repeated negative PII inference within one CLI scan for both `anonymize` and `openai-pf-native`. The bounded Go cache compares complete SHA-256 digests, coalesces simultaneous negative requests, and leaves findings, failures, and cancellation local to each caller. In the [mock HTTP benchmark](../pii-detection.md#repeated-inputs) on Apple M5 Ultra (Go 1.26.11, five-run medians), repeated 4 KiB inputs fell from 8.13 to 1.39 µs/op; unique inputs rose from 5.97 to 7.59 µs/op. These measurements exclude network and model time.

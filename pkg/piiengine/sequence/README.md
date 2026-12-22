# Sequence NER, format v1

`sequence.Load(reader)` reads one PLNER model or PLNC archive through EOF. The
returned model is immutable and safe for concurrent `model.Analyze(text)` calls.
Each `Span` has a `Label` and a half-open `[Start, End)` range in Unicode code
points, **not bytes or grapheme clusters**. No normalization is applied to the
input offsets. Invalid UTF-8 and inputs over 32,768 code points are errors,
not empty detections. The caller must handle these errors explicitly.

Inference uses 38 hashed features per code point, including local character and
script n-grams, word shapes, case-folded words, digit runs and neighboring words.
Viterbi decoding enforces BIO transitions. Scratch storage is per call, bounded
by the input limit, and is not pooled across requests. There is no vocabulary,
model download, native library, confidence calibration or regex fallback.

## Training

Build from the module root with the repository Go toolchain. This builds for a
Linux host such as RunPod; omit `GOOS` and `GOARCH` to train on the build
machine, for example a Mac Studio:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags='-s -w' -o ner-train ./cmd/pleno-ner-train
```

Run with disjoint training and development corpora. Never train on
evaluation-only data such as `ai4privacy/pii-masking-300k`, whose license
requires written permission for derivative models:

```sh
GOMAXPROCS=1 ./ner-train -train train.json -dev dev.json -out model.bin
```

- Each file is a UTF-8 JSON array. Records require `text` and `entities`.
  Each entity requires `label`, `start` and `end` with the same offset semantics
  as inference. The five labels, in order, are `PERSON`, `ADDRESS`,
  `ORGANIZATION`, `BANK_ACCOUNT` and `DATE_OF_BIRTH`.
- Nonempty records may have no entities. Each split must have at least one
  annotated span. Unknown or repeated fields, overlapping or empty spans,
  U+FFFD (including malformed input repaired by the JSON decoder) and identical
  text across splits are rejected. Each file is limited to 256 MiB, 250,000
  records and 16,777,216 code points in total.
- The averaged structured perceptron shuffles with PCG seeds `(1, 2)` and runs
  `-epochs 8` by default (range 1–16). After each example, the resulting weight
  vector counts once toward the average. For step count `N` the accumulated
  sum is `N * current - sum(step_before_update * delta)`. A common positive
  scale maps the largest absolute average to 32,767 before integer rounding.
- Each epoch evaluates the quantized weights. Newline-delimited JSON on stdout
  gives per-label and micro counts, precision, recall and F1. Only matching
  label **and both boundaries in the same record** count; undefined ratios are
  zero. The earliest epoch with maximum dev micro F1 wins. This is model
  selection, not an independent test result.
- The destination must be a new path on a filesystem supporting hard links.
  Use `-compress -out model.plnc` for lossless compression instead of the
  default PLNER output. `model_bytes` and `sha256` describe the file as stored.
  The trainer publishes a private file without replacing existing files and
  reports its SHA-256. Neither logs nor the model contain verbatim examples;
  hashed weights are not a privacy guarantee. Treat artifacts as sensitive.

## Binary layout

The 2,883,910-byte file contains an eight-byte `PLNER\x00\x00\x01` header,
131,085 rows of 11 signed little-endian 16-bit weights, then the SHA-256 of the
header and weights. Columns are `O` then `B`/`I` pairs in label order. The first
131,072 rows are emissions; the last 13 are transitions from each tag, start
scores and end scores. Changes to features or label order require a new format
version. The digest detects corruption, **not authenticity**; verify provenance
and the full-file digest separately before deployment.

`model.MarshalBinary()` always writes PLNER v1. `model.MarshalCompressed()`
writes PLNC v1, codec 4 (`zigzag-planes-cells`): `PLNC\x01\x04`, one raw
DEFLATE stream, then SHA-256 of the prefix and stream. The stream preserves
the PLNER header and digest around a row-major nonzero bitmap (LSB first)
and the low then high byte planes of tag-major ZigZag weights. `Load` caps
archives at 3,129,688 bytes, checks the exact decoded length and both digests,
and rejects trailing data. Compression does not reduce in-memory weight size.

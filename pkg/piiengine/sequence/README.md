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

Run with audited, template-disjoint corpora (see [Corpus audit and splits](#corpus-audit-and-splits)).
Never train on evaluation-only data such as `ai4privacy/pii-masking-300k`,
whose license requires written permission for derivative models:

```sh
GOMAXPROCS=1 ./ner-train -train train.json -dev dev.json -test test.json -out model.bin
```

- Each file is a UTF-8 JSON array. Records require `text` and `entities`.
  Each entity requires `label`, `start` and `end` with the same offset semantics
  as inference. The five labels, in order, are `PERSON`, `ADDRESS`,
  `ORGANIZATION`, `BANK_ACCOUNT` and `DATE_OF_BIRTH`.
- Nonempty records may have no entities. Each split must have at least one
  annotated span. Unknown or repeated fields, overlapping or empty spans,
  U+FFFD (including malformed input repaired by the JSON decoder) and splits
  that fail the corpus audit are rejected. Each file is limited to 256 MiB, 250,000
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

## Corpus audit and splits

Every training run first audits its splits, prints one `{"audit": ...}` line and
stops before training when `violations` is not empty. `-audit` runs the audit
alone. `-test` adds a synthetic test split to the audit; the trainer never
scores it or uses it for model selection.

```sh
./ner-train -split pool.json -train train.json -dev dev.json -test test.json
./ner-train -audit -train train.json -dev dev.json -test test.json
```

The audit derives three keys per record and reports only counts:

- **Text**: the record text as given.
- **Masked template**: the text with each entity replaced by its label.
- **Template family**: the masked template with letters lowercased, each digit
  run reduced to one token, and punctuation and spacing dropped. Line breaks
  are kept.

A **context** is an entity label with up to two family tokens on each side
within its line. A record is Japanese (`ja`) when it contains a Han, Hiragana
or Katakana code point and English (`en`) otherwise.

The audit fails when two splits share a text, a masked template or a template
family. It also fails unless every language found in any split has, in each
split:

- at least `-min-negatives` (default 32) **independent negatives**: distinct
  template families of records without entities that occur in no other split;
- at least `-min-contexts` (default 8) distinct contexts for `PERSON` and the
  same number for `ADDRESS`.

Both minimums must be at least 1, so a split cannot omit a language, its
negatives or its name and address contexts. The report lists, per split,
records and distinct texts, templates and families, and per language records,
negatives, independent negatives, entities per label and distinct contexts per
label. For each pair of splits it lists shared texts, templates and families,
and shared `PERSON` and `ADDRESS` contexts per language. Each `ratio` is the
shared count divided by the smaller of the two distinct counts. Shared contexts
are reported, not rejected. The same input always produces the same bytes; the
report holds no corpus text.

`-split` partitions one pool into new train, dev and test files and writes them
only if the result passes the audit. Records repeating an earlier text are
dropped and counted in `duplicate_texts_dropped`. Whole template families are
assigned together: families are grouped by language and by whether they are
negatives, ordered by SHA-256 within each group, and of every ten the first
goes to test, the second to dev and the rest to train. No seed is involved, and
record order within each file follows the pool.

Family keys are a heuristic. Templates that differ in unannotated filler words
count as different families, so a passing audit bounds template leakage but
does not prove generalization.

## Promotion prerequisites

The weights are experimental. The scanner neither bundles nor selects them, and
dev scores are model selection only. A two-epoch pilot scored dev micro F1
0.9117 but strict span F1 0.5319 on 80 held-out English documents and 0.5545 on
80 Japanese documents, so dev scores do not predict held-out performance.
Before anyone proposes a model for a scanner default, all of the following must
be recorded for one fixed model digest:

- An audit report without violations for the exact train, dev and test files.
- Per-label precision and recall, and strict span F1 (matching label and both
  boundaries), on the template-disjoint test split, per language.
- The same metrics on frozen holdouts, per language. Frozen holdouts are never
  passed to this command, never used for training, model selection, template
  design or threshold tuning, and are scored once per candidate.
  `ai4privacy/pii-masking-300k` is evaluation-only.
- The same metrics for the current baselines on the same documents: the
  `builtin` engine and the released `pleno-anonymize` models.

Meeting these prerequisites does not approve a release. The existing
independent release review gate still decides promotion and is unchanged.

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

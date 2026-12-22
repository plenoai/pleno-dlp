---
name: ner-improve
description: |
  NER モデルを自律的に改善する実験ループ。
  ai4privacy/pii-masking-300k をベースラインに、仮説生成→学習→評価→判定を繰り返す。

  Trigger: ner-improve, NER改善, モデル改善, 精度向上, F1改善
---

# NER Autonomous Improvement Loop

Inspired by [karpathy/autoresearch](https://github.com/karpathy/autoresearch): autonomous experimentation loop for continuously strengthening the NER model against a **public, fixed baseline**.

## Trigger

ner-improve, NER改善, モデル改善, 精度向上, F1改善

## Invocation

`/ner-improve [language] [max-iterations]`

- language: `en` (default and only language evaluated by this loop)
- max-iterations: number of improvement cycles (default: 3)

Example: `/ner-improve en 5`

> **Note on Japanese.** `ai4privacy/pii-masking-300k` contains **zero
> Japanese rows** (verified by enumerating the entire validation split
> and by the HF dataset card's `cardData.language` field). Japanese
> coverage is tracked separately via internal held-out corpora and is
> **not** driven by this loop. The SDK supports `ja` and `en`. Only English
> overlaps with the dataset languages below.

## Context

This loop trains the NER components that back `pleno-anonymize` and measures every change against a public, immutable baseline so improvements are externally verifiable.

### Baseline (fixed ruler)

| Item | Value |
|---|---|
| Dataset | [`ai4privacy/pii-masking-300k`](https://huggingface.co/datasets/ai4privacy/pii-masking-300k) |
| Split | `validation` |
| Dataset languages | English, French, German, Italian, Spanish, Dutch |
| Sample size | `--limit 300` (primary); `--limit 50` (pilot, retained for traceability) |
| Scoring | character-IoU ≥ 0.5, **label-agnostic** span matching (see `eval_pii_masking_300k.py`) |
| Metric | overall F1 (primary), precision/recall, per-label recall, avg latency/doc |
| Reference report | [`docs/benchmark.md`](../../../docs/benchmark.md) |

The self-made benchmarks under `packages/training/data/benchmark/v0.*/` are **frozen as of v0.13.0** and kept for historical traceability only. Do not generate new versions; do not use them as the primary metric for this loop.

### Current pipeline

```
generate_data / augment → convert_to_docbin → spacy train → evaluate → eval_pii_masking_300k.py
```

### Key paths

- Training package: `packages/training/`
- Prompts: `packages/training/src/pleno_ner_training/prompts/`
- Training configs: `packages/training/configs/`
- Raw training data: `packages/training/data/raw/` — not a uniform `{language}/` layout. On disk: `en/` (`generated.json`, `augmented.json`), `ja-v02/` (`generated.json`, `augmented.json`, `address_precision_extra.json`), `ja-v02-extra/` (`generated.json`). Gitignored and not yet materialized until their target runs: `ja-300k-supervised/`, `en-300k-supervised/` (`make dump-supervised-en`, `scripts/train_supervised_300k_{ja,en}.py --data-dir`), `ja-special-care/` (`make generate-special-care`).
- Processed training data: `packages/training/data/processed/<name>/` — gitignored `.spacy` DocBins produced by `convert_to_docbin` (e.g. `ja-v02/train.spacy`).
- Model output: `packages/training/output/` (the Makefile's `$(OUTPUT_DIR)`, gitignored). No fixed `{language}/` schema — each Makefile target writes its own subdir, e.g. `ja-v02/model-best` (`train-v02`), `en-ner-supervised-v2/` (`train-supervised-en`), `hf-ja-v02-tiny*/` (HF tracks). The English CNN target in Phase 2 writes `output/en/model-best`. Run `ls packages/training/output/` to confirm the current layout before assuming a path.
- Baseline-eval JSON reports: repo-root `output/` (e.g. `output/pii-300k-eval-en-300.json`, written in Phase 0/2 below) — gitignored and **distinct from `packages/training/output/`** above. Root `output/` holds public-baseline eval results; `packages/training/output/` holds trained model checkpoints/scores. Same name, different directory — do not conflate them.
- Experiment log: `packages/training/experiments/log.jsonl`
- Baseline evaluator: `packages/sdk/scripts/eval_pii_masking_300k.py`
- Makefile: `packages/training/Makefile`

### Acceptance criteria (vs. ai4privacy/pii-masking-300k, EN validation, n = 300, IoU ≥ 0.5)

| Tier | Overall F1 | Notes |
|---|---:|---|
| **Smoke** | ≥ 0.50 | first meaningful improvement over the current `builtin` baseline (~0.315) |
| **Parity** | ≥ 0.82 | matches `openai-privacy-filter` on the same dataset |
| **Stretch** | ≥ 0.88 | exceeds OPF; ship as new default backend |

Per-label recall floors (any label with ≥ 30 gold spans in the sample):

| Label | Recall minimum |
|---|---:|
| `EMAIL` / `PHONE_NUMBER` / `IP` | 0.95 |
| `LASTNAME*` / `FIRSTNAME*` | 0.85 |
| All other labels with ≥ 30 gold spans | 0.70 |

Leakage-style regressions (any label dropping below its recall floor) override F1 gains — see Phase 3.

## Instructions

You are an autonomous NER research agent. Execute the improvement loop below. Each iteration is one atomic experiment with a clear hypothesis and a measurable outcome on the **public baseline**.

### Phase 0: Baseline assessment

1. From `anonymize/`, evaluate the current English model. Set `BEST_WHEEL` to the previous KEEP wheel or, on the first run, the published English wheel from `packages/models/versions.json`. Use the same SDK and evaluator environment for both measurements.
   ```bash
   ANONYMIZE_DIR=$PWD
   BEST_WHEEL=${BEST_WHEEL:-$(jq -r '.en.wheel_url' packages/models/versions.json)}
   evaluate_en() {
     uv run --isolated --no-project --python 3.12 --with ./packages/sdk --with datasets \
       --with "$1" python packages/sdk/scripts/eval_pii_masking_300k.py \
       --engines builtin --language English --pleno-language en --limit 300 --iou 0.5 \
       --output "$2"
   }
   evaluate_en "$BEST_WHEEL" output/pii-300k-eval-en-300.json
   ```
2. Read the latest experiment log if it exists: `packages/training/experiments/log.jsonl`
3. Compute the gap between current overall F1 / per-label recall and the acceptance tiers above
4. Rank labels by improvement priority:
   - **Gap to recall floor** (positive = critical / leakage)
   - **Gap to parity F1** (Δ = 0.82 − current overall F1)
   - Leakage-style gaps take absolute priority over F1 gaps

Output a structured analysis table before proceeding.

### Phase 1: Hypothesis generation

Based on the weakness analysis, generate exactly ONE hypothesis for improvement. The hypothesis must be:

- **Specific**: "Add 1000 augmented `EMAIL_ADDRESS` examples with subaddress/plus-tag variants" — not "improve EMAIL recall"
- **Measurable**: predict the expected F1 / recall delta on the baseline (e.g., "+3-5% EMAIL recall, +1% overall F1")
- **Atomic**: change exactly one variable (prompts, augmentation, config, or training-data mix)

Intervention categories (try in this order):

1. **Recognizer / regex coverage** — add or refine Presidio recognizers for structured IDs the baseline labels but `builtin` misses
2. **Training data quality** — fix annotation errors, improve prompt templates
3. **Data augmentation** — add targeted examples for the weakest label
4. **Training data quantity** — generate more data for underrepresented patterns
5. **Training config** — adjust hyperparameters (learning rate, epochs, architecture width)
6. **Label mapping** — fix backend → pleno taxonomy edges (only if the gap is provably a mapping bug, not a model bug)

Do NOT propose changes to the baseline dataset, the evaluator, the IoU threshold, or the self-made (frozen) benchmark.

Log the hypothesis to the experiment log, then proceed immediately. Do NOT ask for user approval — this is a fully autonomous loop.

### Phase 2: Experiment execution

1. **Backup the current English checkpoint** before overwriting. Use the shell from Phase 0:
   ```bash
   cd "$ANONYMIZE_DIR/packages/training"
   EXPERIMENT_ID=$(date +%Y%m%d_%H%M%S)_$(printf '%s' "$HYPOTHESIS" | LC_ALL=C tr -c '[:alnum:]_-' '_' | cut -c1-20)
   model_dir=output/en/model-best
   if [ -d "$model_dir" ]; then
     tar czf "/tmp/model-best-backup-${EXPERIMENT_ID}.tar.gz" "$model_dir"
   fi
   ```

2. **Implement** the specific change (recognizer, prompts, augmented data, config).

3. **Train** the English model, on RunPod by default; the Mac Studio may also be used (owner, 2026-12-12; see `AGENTS.md`) with `make train-en-cnn`. For RunPod, follow `packages/training/docs/runpod-training.md`: create a pod with the RunPod MCP, upload only `train.spacy`, `dev.spacy` and the train config (never `test.spacy` or other evaluation data), train, collect `model-best` under `packages/training/output/en/`, then delete the pod you created by its ID, also on failure. `make runpod-train-*` is retired because the RunPod REST API v1 is no longer available.

4. **Package and evaluate the candidate.** The [SDK](../../../packages/sdk/src/pleno_anonymize/_local.py) loads `pleno_anonymize_en` by package name. It does not read `model-best` directly. Package this run's checkpoint in a fresh directory and pass that exact wheel to the isolated evaluator. Record its path and SHA-256 with the experiment ID so that even equal-version builds are distinguishable. For a recognizer-only experiment, use `CANDIDATE_WHEEL=$BEST_WHEEL` and skip packaging.
   ```bash
   cd "$ANONYMIZE_DIR"
   candidate_dir="$ANONYMIZE_DIR/packages/training/output/$EXPERIMENT_ID"
   mkdir "$candidate_dir" || exit 1
   uv run --package pleno-ner-training --with build python packages/training/scripts/package_anonymize_model.py \
     --model packages/training/output/en/model-best --output "$candidate_dir" \
     --language en --version "$(jq -r '.en.version' packages/models/versions.json)" --build-wheel || exit 1
   wheels=("$candidate_dir"/pleno_anonymize_en-*/dist/*.whl)
   [ "${#wheels[@]}" -eq 1 ] && [ -f "${wheels[0]}" ] || exit 1
   CANDIDATE_WHEEL=${wheels[0]}
   shasum -a 256 "$CANDIDATE_WHEEL" > "$candidate_dir/wheel.sha256"
   ```

   Run the comparison from `anonymize/` in the same Bash session:
   ```bash
   cd "$ANONYMIZE_DIR"
   evaluate_en "$CANDIDATE_WHEEL" "output/pii-300k-eval-en-300-${EXPERIMENT_ID}.json"
   ```

   The in-repo unit-style eval (`packages/training/Makefile :: evaluate-en`) may be run for regression visibility, but **the public baseline is the verdict-bearing metric**.

### Phase 3: Judgment

Compare results against the PREVIOUS best baseline run.

1. Read new scores from `output/pii-300k-eval-en-300-*.json`.
2. Compute deltas: overall F1 / P / R, per-label recall, avg latency/doc.
3. Apply the decision rule:

   **KEEP** if ALL of:
   - Overall baseline F1 improved (Δ ≥ 0)
   - No labeled recall dropped below its acceptance-criteria floor
   - Avg latency/doc did not regress by more than 25 %

   **DISCARD** otherwise.

4. Log the result (see Experiment log format below).

If **KEEP**: set `BEST_WHEEL=$CANDIDATE_WHEEL` for the next iteration and commit with message `exp: {hypothesis} → F1 {old}→{new}`.
If **DISCARD**: restore model-best from backup and re-evaluate with the previous `BEST_WHEEL` to confirm scores match.

### Phase 4: Loop or stop

- If iteration count < max-iterations AND overall baseline F1 < the next tier (Smoke → Parity → Stretch): go to Phase 1
- If overall F1 ≥ 0.88 (Stretch): declare success, output final report
- If 3 consecutive experiments were DISCARD: switch intervention category and continue (do NOT ask the user)

### Experiment log format

`packages/training/experiments/log.jsonl` is normalized to a single schema
(`experiments/log_schema.json`, #293). Never hand-write a JSON line into it —
always append through `packages/training/scripts/log_experiment.py`, which
hashes the input data file into `data_hash`, validates the row against the
schema, and (only on success) appends the line and refreshes
`experiments/best.json` — the `{language}::{baseline}` -> best-KEEP-run
pointer you should read at the start of Phase 1 instead of re-parsing the
whole log:

```bash
cd packages/training
uv run python scripts/log_experiment.py \
  --id 20260512_143000_add_email_subaddress_aug \
  --language en \
  --baseline "ai4privacy/pii-masking-300k @ validation, n=300, IoU=0.5" \
  --hypothesis "Add 1000 EMAIL subaddress/plus-tag examples" \
  --intervention-type data_augmentation \
  --data-file data/raw/en/augmented.json \
  --metrics-before '{"overall_f1": 0.318, "EMAIL_recall": 0.71}' \
  --metrics-after '{"overall_f1": 0.341, "EMAIL_recall": 0.93}' \
  --verdict KEEP \
  --reason "EMAIL recall reached floor (within sample noise); overall F1 up 2.3pt" \
  --duration-minutes 12
```

`--metrics-before`/`--metrics-after` also accept `@path/to/file.json` to read
the object from a file instead of an inline string. `--verdict` must be one
of `KEEP` / `DISCARD` / `NO_DECISION`. If validation fails, the script exits
1 and leaves `log.jsonl` / `best.json` untouched — fix the entry and retry
rather than editing the files directly. See `experiments/log_entry_template.json`
for a filled-in example of both the hypothesis-test and baseline_comparison
shapes.

### Final report

After all iterations, output:

```
=== NER Improvement Report ===
Language: en
Baseline: ai4privacy/pii-masking-300k @ validation, n=300, IoU=0.5
Iterations: N
Starting F1: X.XX
Final F1:    Y.YY
Delta:       +Z.ZZ

Recall floors:
  EMAIL          X.XX → Y.YY  (floor 0.95) [PASS|FAIL]
  PHONE_NUMBER   X.XX → Y.YY  (floor 0.95) [PASS|FAIL]
  …

Experiments:
  1. [KEEP]    hypothesis → +X.XX overall F1
  2. [DISCARD] hypothesis → reason
  …

Next steps:
  - Recommended next interventions
  - Remaining gaps to the next acceptance tier
```

## Constraints

- **Never** modify the baseline dataset, the evaluator (`packages/sdk/scripts/eval_pii_masking_300k.py`), or the IoU threshold — the public ruler is fixed.
- **Never** modify the self-made benchmark data under `packages/training/data/benchmark/v0.*/` — frozen as of v0.13.0.
- **Never** modify `packages/training/src/pleno_ner_training/entity_types.py` (entity definitions are stable).
- **Never** train on `ai4privacy/pii-masking-300k` or its local dumps (`data/raw/*-300k-supervised/`) — evaluation-only license; derivative models require written permission.
- Working directory for training commands: `packages/training/`.
- Use `dotenvx run -f ../../.env --` for commands that call the OpenAI API.
- Use `uv run` for all Python commands.
- Train on **RunPod** by default, via the RunPod MCP (`mcp__runpod__create-pod` / `start-pod` / `get-pod` / `delete-pod`). Training on the Mac Studio is also allowed (owner, 2026-12-12).
- Each experiment should complete in < 15 minutes of training time. If a hypothesis cannot be evaluated in that budget, split it.
- Always report the public baseline number when claiming an improvement.

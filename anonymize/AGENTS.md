pleno-anonymizeは、個人情報を匿名化するためのサービスです
適宜pushしてバージョン管理すること
use runpod for training (use runpod mcp: `mcp__runpod__*` — `create-pod`, `start-pod`, `get-pod`, `delete-pod`, etc.)
do not train on local machine
  - 2026-12-12 の本人の発言「今のmacstudioもかなりスペックあるから使えるなら使ってみて欲しい。」により更新: 既定は RunPod。Mac Studio での学習も可 (`make train*`)。

<!-- agentops:dreaming:start -->
# Project memory (managed by agentops dreaming — do not edit between markers)

## ai4privacy-license-constraint ([[ai4privacy-license-constraint]])
ai4privacy/pii-masking-300k は非商用・派生物公開に書面許諾が必要 — 訓練には使えず評価専用

## en-model-030-release-complete ([[en-model-030-release-complete]])
2026-07-05 ner-improve ループ完了: EN/JA 0.3.0 + SDK 0.2.5 全リリース完了 (HF/PyPI/本番)

## face-redaction-feature ([[face-redaction-feature]])
Face redaction via OpenCV YuNet merged in PR #195; README banner uses presidio OCR redaction

## readme-redact-banner ([[readme-redact-banner]])
README before/after presidio OCR redaction banner + reproducible generator script
<!-- agentops:dreaming:end -->

## Monorepo layout

This directory is the uv workspace formerly hosted at plenoai/pleno-anonymize
(archived; history imported with `git subtree`). Run uv, ruff, and pytest from
`anonymize/`. Workflows are `.github/workflows/anonymize-*.yml` at the
repository root. Release tags: `anonymize-sdk/vX.Y.Z` (PyPI
`pleno-anonymize`), `anonymize-presidio-extras/vX.Y.Z` (PyPI
`pleno-presidio-extras`). Model uploads to Hugging Face have no workflow since 2026-12-09. Never push
a bare `vX.Y.Z` tag for this workspace: that releases the pleno-dlp Go binary.
`.github/workflows/website.yml` deploys the website under `website/` to
https://plenoai.com/pleno-dlp/anonymize/. A new route in `website/src/App.tsx`
also needs an entry in `routes` in `website/vite.config.ts`. `/docs` is generated from `website/public/openapi.json`; syntax
the parser does not support fails `pnpm test`.
`openapi.json` is generated from the server: after changing the API, run
`uv run python -m src.openapi_spec` in `server/`. A stale file fails the server
tests.

# Model Versioning

Hugging Face のモデル配布先と、PyPI の SDK 公開手順を記載する。
`0xhikae/ja-ner-onnx` を公開していた tag 起点の workflow は、GitHub Secrets・トークン認証を使わない方針に伴い廃止された。

## Semver の解釈 (NER モデル文脈)

| 種別 | 例 | 該当する変更 |
|---|---|---|
| MAJOR | `v0.x` → `v1.0` | label schema 変更 / tokenizer 変更 / API 互換破壊 |
| MINOR | `v0.13` → `v0.14` | 新エンティティ追加 / 学習データ大幅増 / 評価指標 +X% |
| PATCH | `v0.13.0` → `v0.13.1` | 同 schema・同 data・hyperparameter 微調整のみ |

互換破壊 (MAJOR bump) の判定例:
- `LABEL_LIST` の要素を削除・改名
- tokenizer (base model) を `ku-nlp/deberta-v2-tiny-japanese` から差し替え
- 推論時の output shape / id2label が変わる

これらに該当する場合は CHANGELOG にも明記する。

## Hugging Face のモデル配布先

| 配布先 | 用途 | 参照元 |
|---|---|---|
| `0xhikae/ja-ner-onnx` | spaCy CNN の ONNX 成果物。既存 revision の配布記録 | `export_onnx.py` |
| `0xhikae/pleno_anonymize_ja` / `pleno_anonymize_en` | SDK が取得する 0.3.0 のモデル wheel。公開に使うローカルターゲットは `make push-model-hf` / `make push-model-hf-en` | `packages/sdk/src/pleno_anonymize/_models.py` の `MODEL_WHEELS` |
| `0xhikae/ja-ner-appi-v1-onnx` | サーバーの APPI エンジンが取得する DeBERTa v2 ONNX モデル | `server/src/app.py` の `_APPI_MODEL_ID` |

## SDK wheel (`pleno_anonymize_ja`/`_en`) の version single source of truth (#296)

SDK がインストールする spaCy wheel の version と URL は Packaging と SDK の両方で使用する (#296)。

`packages/models/versions.json` を言語ごとの `{version, hf_repo, wheel_url}`
の single source of truth とし、以下のフローに統一する:

1. `make release-model MODEL_LANG=<ja|en> MODEL_VERSION=<x.y.z>`
   (`packages/training/` から実行) — versions.json を更新し、その version
   で該当言語の package target を実行し、SDK 側の整合性テスト
   (`packages/sdk/tests/test_model_versions.py`) を流す。
2. テストが落ちた場合 (version を上げた直後は必ず落ちる):
   `packages/sdk/src/pleno_anonymize/_models.py` の `MODEL_WHEELS` を
   versions.json の新しい wheel_url に手編集する。`_models.py` は SDK が
   standalone で動くために versions.json を実行時に読まない設計 (同ファイル
   23-25行のコメント参照) なので、生成ではなくこのテストで両者を拘束する。
3. 上の 1〜2 コマンドが最後に案内する既存フロー — `push_model_to_hf.py` で
   wheel を HF Hub に push し、`packages/sdk/pyproject.toml` の version を
   上げて `anonymize-sdk/vX.Y.Z` tag を push (trusted publishing で PyPI に出荷) —
   を実行する。ここは #296 の変更範囲外で、既存の手順のまま。

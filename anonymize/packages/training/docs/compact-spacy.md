# spaCy HashEmbedCNN の重みを再学習せずに圧縮する

`scripts/compact_spacy.py` は既存の NER モデルから次の 3 種類の候補を作る。
Theta 本体は使用しない。モデルの学習、公開、SDK への組み込みは行わない。

| ディレクトリ | 変換 | `spacy.load` |
|---|---|---|
| `fp32/` | `vocab/strings.json` を空の配列に置換。重みは元ファイルをそのままコピー | 可 |
| `packed/` | `fp32/` の `tok2vec` と `ner` の Thinc `params` 配列を FP16 に丸め、`model.fp16` に保存 | 不可。復元用 |
| `restored/` | `packed/` の FP16 を FP32 に拡張し、通常の `model` に戻す | 可 |

HashEmbedCNN は入力から作ったハッシュを使うため、学習時の文字列一覧を再配布する必要がない。
ただし、元の文字列とハッシュの逆引きまで保存する変換ではない。元の重みを維持する場合は
`fp32/` を使う。転送量を優先する場合は `packed/` **だけ**を転送して復元する。
FP16 化は非可逆であり、復元しても丸め前の値には戻らない。推論はどちらも FP32 で、
実行時の重みメモリの半減や高速化は意味しない。

## 前提と実行手順

信頼できるローカルの spaCy モデルディレクトリを指定する。対応する構成は日本語または英語の
標準トークナイザーと、`HashEmbedCNN.v2` → `Tok2VecListener.v1` →
`TransitionBasedParser.v2` の NER のみ。追加・無効化コンポーネント、静的ベクトル、
語彙のルックアップテーブル、シンボリックリンクを含む入力は拒否する。
変換対象は Thinc の有限な FP32 パラメータのみ。FP16 オーバーフローもエラーとする。
これは任意の外部モデルを安全に読み込むためのサンドボックスではない。

リポジトリの `anonymize/` から実行する。`SOURCE` は `config.cfg` と `meta.json` がある
ディレクトリに設定する。出力先は入力ディレクトリの外にある未作成のパスに限る。

```bash
SOURCE=/path/to/pleno_anonymize_ja-0.3.0
WORK=$(mktemp -d)
SCRIPT=packages/training/scripts/compact_spacy.py
DATA=packages/training/data/benchmark
uv run --locked --package pleno-ner-training python "$SCRIPT" build "$SOURCE" "$WORK/result" \
  "$DATA"/{v0.10.0,v0.11.0,v0.12.0,v0.12.1-leak-fixed,v0.13.0-held-out}/ja/raw.json

uv run --locked --package pleno-ner-training python "$SCRIPT" restore \
  "$WORK/result/packed" "$WORK/standalone"
uv run --locked --package pleno-ner-training python -c \
  'import spacy, sys; print(spacy.load(sys.argv[1]).pipe_names)' "$WORK/standalone"
uv run --locked --package pleno-ner-training pytest -q packages/training/tests/test_compact_spacy.py
```

`build` は元モデルと保存後に再ロードした `fp32/`・`restored/` に同じ順序で本文を渡す。
各 `raw.json` は `text` と `entities` を持つレコードの配列で、各正解は文字単位の
`start`（含む）、`end`（含まない）、`label` を持つ。`report.json` には本文を出力せず、
行番号・開始・終了・ラベルの完全一致で検出の増減と正解に対するラベル別の適合率 `p`、
再現率 `r`、F1 `f` を集計する。いずれかの候補に検出差があればレポートと候補を残して
終了コード 1 を返す。`restore` 単体では入出力の検証とロードのみ行い、比較は実行しない。

## 日本語 2 モデルの実測

Python 3.13.17、spaCy 3.8.16、Thinc 8.3.13、NumPy 2.4.4、SudachiPy 0.6.11、
SudachiDict-core 20260116、CPU、バッチサイズ 32。0.3.0 は `pleno_anonymize_ja` の
モデルディレクトリ、0.2.0 は旧 `plenoai/pleno-anonymize` のコミット
`05931fb01447717a060d37dcb695bb92de0d155d` にある
`packages/models/ja_ner_ja-0.2.0/ja_ner_ja/ja_ner_ja-0.2.0`（LFS 実体）を使用した。

両版とも 1,464,406 パラメータ。配列のデータ部分は **5,857,624 → 2,928,812 bytes**。
次表の単位は bytes。各ディレクトリ配下の全ファイルの論理サイズと、それらを同じ条件
（相対パス、ZIP DEFLATE レベル 9）でまとめたサイズを別々に比較した。wheel、
外部の形態素辞書、評価レポートを含めない。

| 版 | 形式 | 展開時 | ZIP |
|---|---|---:|---:|
| 0.3.0 | 元モデル | 11,810,736 | 6,023,150 |
| 0.3.0 | fp32 | 5,870,075 | 5,435,982 |
| 0.3.0 | packed | 2,941,260 | 2,692,725 |
| 0.3.0 | restored | 5,870,075 | 3,369,361 |
| 0.2.0 | 元モデル | 7,390,231 | 5,604,215 |
| 0.2.0 | fp32 | 5,870,004 | 5,434,677 |
| 0.2.0 | packed | 2,941,189 | 2,692,103 |
| 0.2.0 | restored | 5,870,004 | 3,367,910 |

元モデルに対する `packed/` の ZIP 削減率は 0.3.0 が **55.29%**、0.2.0 が **51.96%**。
一方、`fp32/` の展開時削減率はそれぞれ 50.30%、20.57% で、文字列一覧の大きさに依存する。

5 セット合計 1,499 行（重複を除くと 604 本文、正解は延べ 895 スパン）で、0.3.0 は
延べ 1,529 スパン、0.2.0 は延べ 641 スパンを検出した。両版とも各版の元モデルに対して
`fp32/` と `restored/` の差は 0 行、追加・消失とも 0 スパンで、5 ラベルの各指標は
変化しなかった。これは重複を含む回帰検査であり、未知の入力での一致や独立な精度評価を
保証するものではない。英語の実モデルは未評価。

## ローカル専用の JA 0.3.0 wheel

`scripts/compact_spacy_wheel.py` は通常の出荷処理とは別の実験用コマンドである。
上記の `SOURCE` 配下の全ファイルの相対パスと内容の SHA-256 を照合し、既知の JA 0.3.0
だけを受け付ける。通常版と同じパッケージ名を使うため、隔離環境で一度に片方だけを
利用し、公開したり本番のモデルを置き換えたりしない。

```bash
uv run --locked --package pleno-ner-training python \
  packages/training/scripts/compact_spacy_wheel.py "$SOURCE" "$WORK/wheels"
for variant in fp32 fp16; do
  site="$WORK/site-$variant"
  uv pip install --offline --no-deps --target "$site" \
    "$WORK/wheels/pleno_anonymize_ja-0.3.0+$variant-py3-none-any.whl"
  PYTHONPATH="$site" PLENO_COMPACT_JA_SOURCE="$SOURCE" \
    uv run --locked --package pleno-ner-training python -m pytest -q -m slow \
    packages/training/tests/test_compact_spacy.py
done
```

`0.3.0+fp32` は元の語彙と重みを維持した対照。`0.3.0+fp16` は文字列一覧を空にし、
FP16 配列を通常の `model` ファイル名で格納する。利用側は従来どおり
`spacy.load("pleno_anonymize_ja")` を呼ぶ。パッケージの `load` がロード直後に無効化中の
コンポーネントを含む全パラメータをメモリ上で FP32 に戻す。`exclude` されたコンポーネントは
読み込まない。手動復元とディスクキャッシュは不要。モデル内部のディレクトリを直接
`spacy.load` に渡すとこの処理を通らないため、必ずパッケージ名でロードする。

同一条件（setuptools 83.0.0、`SOURCE_DATE_EPOCH=946684800`）で作った wheel のサイズは
対照が 6,057,867 bytes、FP16 版が 2,698,320 bytes（**55.46% 削減**）。再ビルドでも両方の
ファイルがそれぞれバイト単位で一致した。各 wheel を別々にインストールし、重複を除いた
604 本文で比較した結果、両方とも元の 603 検出と開始・終了位置・ラベルが一致した。

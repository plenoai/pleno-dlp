# RunPod CPU Training Guide

spaCy CNN学習をRunPod CPUポッドで実行する手順。

RunPod REST API v1 (`rest.runpod.io/v1`) は提供を終了した。これを使っていた
`scripts/runpod_train.py` は廃止し、`make runpod-train-ja` / `make runpod-train-en`
は通信も課金もせずに失敗する。後継の v2 クライアントはまだ無い。学習は RunPod MCP
(`mcp__runpod__*`) か RunPod console でポッドを作成し、以下の手順で行う。

## 推奨構成

| 項目 | 推奨値 | 備考 |
|---|---|---|
| インスタンス | CPU5 Compute-Optimized | 5+ GHz, DDR5, AMD EPYC 4564P |
| vCPU / RAM | **8 vCPU / 16 GB** | OOM回避のため必須（下記参照） |
| コスト | $0.28/hr | 学習30-60分 = $0.14-0.28/回 |
| イメージ | `runpod/base:0.6.2-cpu` | Python 3.13同梱の RunPod Ubuntu 20.04 系イメージ |
| SSH | 有効必須 | ポッド作成時に `22/tcp` を公開し、SSH/SCPで接続する |

値が古くなった場合は https://console.runpod.io/deploy?type=CPU で最新の
イメージ/フレーバーを確認し、本ドキュメントを更新すること（IPのような一過性の値は
書かない）。

## OOM（メモリ不足）に関する重要な注意

**2 vCPU / 4 GB および 4 vCPU / 8 GB ではOOMが発生します。必ず 8 vCPU / 16 GB 以上を使用してください。**

### 過去のOOM事例

| 構成 | データ量 | メモリ使用量 | 結果 |
|---|---|---|---|
| 2 vCPU / 4 GB ($0.07) | 15,965 docs | 4GB超 | OOM: プロセスkilled |
| 4 vCPU / 8 GB ($0.14) | 28,167 docs | 8.8GB (iter4) → 100% (iter8) | iter4は動作、iter8でOOM |
| 4 vCPU / 8 GB ($0.14) | 34,241 docs | 100% | OOM: SSH接続不可 |
| **8 vCPU / 16 GB ($0.28)** | **34,241 docs** | **11GB** | **安定稼働** |

### なぜOOMが起きるか

- spaCyの学習はデータ量に比例してメモリを消費する
- 特にDocBinの読み込みとバッチ処理で大量のメモリを使用
- RunPodのコンテナRAMは表示値通り（ホストRAMは共有だが利用不可）
- メモリ100%に達するとSSHdも応答不能になり、ログ取得・モデル回収が不可能

### OOM回避のルール

1. **8 vCPU / 16 GB ($0.28/hr) を最小構成とする**
2. データ量が40,000件を超える場合は 16 vCPU / 32 GB ($0.56/hr) を検討
3. 学習中のメモリ使用量は別ターミナルから `ssh -o StrictHostKeyChecking=yes -p <port> root@<ip> free -h` で確認する
4. **コスト節約のために小さいインスタンスを選ぶと、OOMでデータとコストの両方を失う** — 大きめを選ぶ方が結果的に安い

## 手順

### 1. データ準備 (ローカル)

```bash
cd packages/training

# augment → convert
uv run python -m pleno_ner_training.augment_ja_data \
  --input data/raw/ja-v02/generated.json \
  --output data/raw/ja-v02/augmented.json \
  --augment-count 5000

uv run python -m pleno_ner_training.convert_to_docbin \
  --language ja \
  --input data/raw/ja-v02/augmented.json \
  --output-dir data/processed/ja-v02
```

出力先には学習用の `train.spacy` / `dev.spacy` のほかに評価用の `test.spacy` もできる。
`test.spacy` はアップロードしない。

### 2. 学習実行

1. 上の推奨構成でポッドを作成する。作成前に時間単価を確認し、想定（$0.28/hr）を
   超える場合は作成しない。返されたポッド ID を控える。
2. SSH の接続先を待つ。待つ時間の上限は 5 分とする。ポッドは公開 IP を持たない場合が
   あり、そのときは直接 TCP の SCP が使えない。上限までに接続先が得られなければ
   手順 6 へ進む。
3. SSH host key を照合する（[runpod-gpu-inference.md](runpod-gpu-inference.md) と同じ
   手順）。検証を無効にするフラグは使わない。
4. 学習に使うファイルだけを、名前を指定してアップロードする。ディレクトリごと送ると
   評価用の `test.spacy` が混ざるため、`scp -r` は使わない。

   ```bash
   ssh -o StrictHostKeyChecking=yes -p <port> root@<ip> mkdir -p /workspace/data
   scp -o StrictHostKeyChecking=yes -P <port> configs/train_cnn.cfg \
     data/processed/ja-v02/train.spacy data/processed/ja-v02/dev.spacy \
     root@<ip>:/workspace/data/
   ```

5. ポッド上で学習し、`model-best` を回収する。英語は `configs/train_cnn_en.cfg` と
   `data/processed/en` を使い、`ja_core_news_sm` は不要。

   ```bash
   # ポッド上
   cd /workspace
   python3.13 -m pip install spacy \
     "ja_core_news_sm@https://github.com/explosion/spacy-models/releases/download/ja_core_news_sm-3.8.0/ja_core_news_sm-3.8.0-py3-none-any.whl"
   timeout 2h python3.13 -m spacy train data/train_cnn.cfg --output output \
     --paths.train data/train.spacy --paths.dev data/dev.spacy

   # ローカル
   mkdir -p output/ja-v02
   scp -o StrictHostKeyChecking=yes -P <port> -r root@<ip>:/workspace/output/model-best output/ja-v02/
   ```

6. **成功・失敗を問わず**、手順 1 で控えた ID のポッドだけを削除する。名前や一覧から
   推測して削除しない。

### 3. ベンチマーク評価 (ローカル)

```bash
for v in v0.4.0 v0.5.0 v0.12.0; do
  uv run python -m pleno_ner_training.evaluate_benchmark \
    --model output/ja-v02/model-best --language ja --version $v
done
```

## 注意事項

- **pythonコマンド**: RunPod Ubuntu 20.04系イメージでは `python3` が3.8を指すため、
  `python3.13` を使う。
- **メモリ**: 4GB RAMではOOMするため、8 vCPU/16GB 以上を使用（上記参照）。
- **コスト管理**: 学習が失敗した場合も、作成したポッドを必ず削除する（手順 2-6）。
- **SSH鍵**: RunPodアカウントに `~/.ssh/id_ed25519` などの
  公開鍵を登録しておくこと。

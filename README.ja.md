<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/banner.png">
  <img src="docs/assets/banner.gif" alt="Pleno DLP" width="100%">
</picture>

<p align="center">
  <a href="README.md" lang="en">English</a> / <strong>日本語</strong> ·
  <a href="https://speakerdeck.com/hikaruegashira/policy-driven-pii-control-for-your-company">OASec 2026 発表資料 ↗</a>
</p>

<h1 align="center">個人情報とシークレットの露出をたどってリスクを見極める</h1>

[Pleno DLP](docs/cli-guide.md) は手元のファイルと Git 履歴をスキャンします。混入したコミットを特定して修正の優先順位を決められます。

## クイックスタート

Go でインストールします。架空のメールアドレスと氏名をオフラインで検出します。

```sh
go install github.com/plenoai/pleno-dlp/cmd/pleno-dlp@latest
printf '%s\n' 'Email: alex@example.com' '氏名: 山田太郎' |
  pleno-dlp scan stdin --pii-engine builtin --no-verify --fail-on critical
```

リポジトリのルートで手元のファイルと直近 100 件のコミットをスキャンします。

```sh
pleno-dlp scan filesystem . --pii-engine builtin --no-verify
pleno-dlp scan git --repo . --max-depth 100 --pii-engine builtin --no-verify
```

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/banner.png">
  <img src="docs/assets/banner.gif" alt="Pleno DLP" width="100%">
</picture>

<p align="center"><a href="README.md" lang="en">English</a> / <strong>日本語</strong></p>

<h1 align="center">継続的なフォレンジックを支える、リスクに基づく個人情報とシークレットの検出</h1>

<p align="center">
  <a href="https://speakerdeck.com/hikaruegashira/policy-driven-pii-control-for-your-company" title="OASec 2026 の発表資料を Speaker Deck で見る">
    <img alt="OASec 2026 発表資料：Policy-Driven PII Control for Your Company" src="https://img.shields.io/badge/Presented%20at-OASec%202026-16845B">
  </a>
</p>

[Pleno DLP](docs/cli-guide.md) を使えば、ファイルに含まれる個人情報やシークレットを見つけ、混入したコミットをたどって、どれから対処すべきかを判断できます。

## クイックスタート

Go でインストールし、架空のメールアドレスと氏名をオフラインで検出します。

```sh
go install github.com/plenoai/pleno-dlp/cmd/pleno-dlp@latest
printf '%s\n' 'Email: alex@example.com' '氏名: 山田太郎' |
  pleno-dlp scan stdin --pii-engine builtin --no-verify --fail-on critical
```

リポジトリのルートで、手元のファイルと直近 100 件のコミットをスキャンします。

```sh
pleno-dlp scan filesystem . --pii-engine builtin --no-verify
pleno-dlp scan git --repo . --max-depth 100 --pii-engine builtin --no-verify
```

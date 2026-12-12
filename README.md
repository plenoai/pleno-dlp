<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/banner.png">
  <img src="docs/assets/banner.gif" alt="Pleno DLP" width="100%">
</picture>

<p align="center"><strong>English</strong> / <a href="README.ja.md" lang="ja">日本語</a></p>

<h1 align="center">Risk-Based Detection of PII and Secrets for Continuous Forensics</h1>

<p align="center">
  <a href="https://speakerdeck.com/hikaruegashira/policy-driven-pii-control-for-your-company" title="View the OASec 2026 presentation slides on Speaker Deck">
    <img alt="Presented at OASec 2026: Policy-Driven PII Control for Your Company (slides)" src="https://img.shields.io/badge/Presented%20at-OASec%202026-16845B">
  </a>
</p>

[Pleno DLP](docs/cli-guide.md) helps you find exposed personal data and secrets, trace them to the commits that introduced them, and decide what to fix first.

## Quick start

Install with Go, then scan a fictional email address and name offline:

```sh
go install github.com/plenoai/pleno-dlp/cmd/pleno-dlp@latest
printf '%s\n' 'Email: alex@example.com' '氏名: 山田太郎' |
  pleno-dlp scan stdin --pii-engine builtin --no-verify --fail-on critical
```

From your repository root, scan the files on disk and the last 100 commits:

```sh
pleno-dlp scan filesystem . --pii-engine builtin --no-verify
pleno-dlp scan git --repo . --max-depth 100 --pii-engine builtin --no-verify
```

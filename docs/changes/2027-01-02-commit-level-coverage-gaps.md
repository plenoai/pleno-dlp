Owners: connector-engineer, core-engineer, qa

`scan github --publish-partial-repository-state` now skips only the commits it cannot read: the walk continues behind them, ref heads advance, and the skipped commits are stored as `retry_commits` and scanned again on every run until they succeed. The checkpoint is also published when failed repositories and accepted archive skips occur in the same run. Every gap is still reported on the `coverage:` lines.

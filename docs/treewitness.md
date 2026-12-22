The local suite writes the existing quality-v1 receipt when
`bash .github/scripts/local-run.sh run` passes in an isolated checkout.
Commit the receipt with the tested changes using a verified signature.
Treewitness validates the signed history and receipt and reports
`Treewitness / local-quality` on the commit. The production installation is
189286639 on repository 1230766107.

Treewitness reports quality on pushes to main. The Actions test workflow
remains available for manual verification. Tag releases check main ancestry,
the local quality receipt, and commit signatures. The verifier uses the last
successful automatic verification run as a checkpoint when it belongs to
the tagged commit's first-parent history.

Same-repository pull request branches that cannot run the suite or sign
commits, such as `hikaevi/*` automation branches, get the receipt from CI.
The `quality-receipt` workflow runs on `pull_request` with a read-only
token. It skips the suite when the head already carries a matching receipt.
Otherwise it runs `local-run.sh run` and uploads the tested commit ID as an
artifact. The `quality-receipt-commit` workflow then runs from the default
branch on `workflow_run` with `contents: write`. It confirms that the
artifact names the run's head commit and that the branch has not moved. It
fetches the commit objects without checking them out and computes the digest
with the default-branch `local-run.sh digest`. It creates the receipt commit
through the Git Data API, and GitHub signs that commit as verified. Pull
requests from forks are skipped. GitHub gives Dependabot-triggered
`workflow_run` jobs a read-only token, so Dependabot branches still need a
receipt recorded by a maintainer.

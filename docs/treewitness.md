The local suite writes the existing quality-v1 receipt when
`bash .github/scripts/local-run.sh run` passes in an isolated checkout.
Commit the receipt with the tested changes using a verified signature.
Treewitness validates the signed history and receipt and reports
`Treewitness / local-quality` on the commit. The production installation is
189286639 on repository 1230766107.

`quality-gate` is the required status check on main. It accepts either proof:

| Path | When | Cost |
| --- | --- | --- |
| Treewitness | The head has a verified signature and a matching receipt | Seconds |
| Actions | Treewitness fails, or does not report within two minutes | One full suite run |

The workflow reads the official `Treewitness / local-quality` check (App 6070083) on the head
commit. If that check did not succeed, the job runs `local-run.sh run` itself.
A commit without a receipt, such as a bot squash merge, gets a failed
`Treewitness / local-quality` check by design; the `quality-gate` result for the
same commit decides whether main is healthy.
An API error counts as a failed Treewitness check, never as a pass. The Actions
path needs only a read-only token and commits nothing, so it also covers
Dependabot, fork and `hikaevi/*` branches. The job has no `if` condition because
GitHub treats a skipped required check as passed. `dogfooding-bump` dispatches
the workflow on its branch because `GITHUB_TOKEN` pushes fire no
`pull_request` event.

`quality-gate` also runs on pushes to main. Tag releases check main ancestry,
commit signatures, and either the local receipt or a successful `quality-gate`
run for the push of the tagged commit to main. If a release fails because that
run has not finished, rerun the release job after it succeeds. The verifier uses
the last successful automatic verification run as a checkpoint when it belongs
to the tagged commit's first-parent history. The Actions `test` workflow remains
available for manual verification.

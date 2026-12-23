The local suite writes the existing quality-v1 receipt when
`bash .github/scripts/local-run.sh run` passes in an isolated checkout.
Commit the receipt with the tested changes using a verified signature.
Treewitness validates the signed history and receipt and reports
`Treewitness / local-quality` on the commit. The production installation is
189286639 on repository 1230766107.

`quality-gate` is the required status check on main. It accepts any of these proofs:

| Path | When | Cost |
| --- | --- | --- |
| Treewitness | The head has a verified signature and a matching receipt | Seconds |
| Pull request result | A push to main whose tree the suite already passed on in the pull request | Seconds |
| Actions | None of the above | One full suite run |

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

`quality-gate` also runs on pushes to main. There `reuse-pr-gate.sh` skips the
suite when all of these hold: the push is the merge of one pull request from this
repository; merging its head into the previous main commit gives the pushed tree;
its `pull_request` run started at least a minute after main reached that previous
commit; and that run executed the suite successfully. The run then used this
commit's workflow on this commit's content. If main moved while the pull request
was open, the suite runs again. Tag releases check main ancestry,
commit signatures, and either the local receipt or a successful `quality-gate`
run for the push of the tagged commit to main. If a release fails because that
run has not finished, rerun the release job after it succeeds. The verifier uses
the last successful automatic verification run as a checkpoint when it belongs
to the tagged commit's first-parent history. The Actions `test` workflow remains
available for manual verification.

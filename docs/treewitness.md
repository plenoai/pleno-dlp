The local suite writes the existing quality-v1 receipt when
`bash .github/scripts/local-run.sh run` passes in an isolated checkout.
Commit the receipt with the tested changes using a verified signature.
Treewitness validates the signed history and receipt and reports
`Treewitness` on the commit. The production installation is
189286639 on repository 1230766107.

Treewitness reports quality on pushes to main. The Actions test workflow
remains available for manual verification. Tag releases check main ancestry,
the local quality receipt, and commit signatures. The verifier uses the last
successful automatic verification run as a checkpoint when it belongs to
the tagged commit's first-parent history.

`verify-treewitness-release.sh` selects the highest-ID `Treewitness` run
from App 6070083 on the exact tag commit. It considers the legacy name
`Treewitness / local-quality` only if no current-name run exists. A pending
or failed current run blocks verification even if a legacy run passed.

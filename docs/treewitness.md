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

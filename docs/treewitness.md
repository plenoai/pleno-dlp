The local suite writes the existing quality-v1 receipt when
`bash .github/scripts/local-run.sh run` passes in an isolated checkout.
Commit the receipt with the tested changes using a verified signature.
Treewitness validates the signed history and receipt and reports
`Treewitness / local-quality` on the commit. The production installation is
189286639 on repository 1230766107.

Before merging the cutover, confirm both the existing verifier and App
6070083 succeeded on the same signed main commit. Configure protection for
main with the check bound to this App. For a release, the tagged commit
must belong to protected main and its latest matching App check must have
completed successfully before build jobs start. A pending or missing check
blocks the build. Rerun the failed quality job after the check succeeds.

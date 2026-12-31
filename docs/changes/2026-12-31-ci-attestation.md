Owners: architect, qa

Replace the committed local quality receipt and its Treewitness check with a CI
attestation. `quality-gate` runs the suite, and on main it signs an in-toto
statement that binds the commit to its signature check and suite result with
Sigstore keyless. `release.yml` verifies that statement for the tagged commit and
publishes it with the release. `local-run.sh`, `.github/local-runs`, and the
manual `test.yml` workflow are gone; the suite is now `.github/scripts/quality.sh`.

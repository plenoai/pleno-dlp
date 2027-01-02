Owners: architect, qa

Replace the committed local quality receipt with a CI attestation. `quality-gate`
runs the suite, and on main it signs an in-toto statement that binds the commit
to its signature check and suite result with Sigstore keyless. `release.yml`
verifies that statement for the tagged commit and publishes it with the release.
The suite is defined in `.github/scripts/quality.sh`.

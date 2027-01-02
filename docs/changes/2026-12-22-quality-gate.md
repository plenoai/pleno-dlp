Owners: architect, qa

`quality-gate` replaced the `quality-receipt` workflows. It reused a successful
check attached to the pull request head when available and otherwise ran the
same suite on Actions, so Dependabot, `hikaevi/*` and dogfooding pull requests
could merge without signing and committing a local receipt or conflicting on
its file. Tag releases accepted a successful `quality-gate` run on main in
place of the receipt.

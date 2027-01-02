Owners: architect, qa

`quality-gate` replaced the earlier pull request quality workflow. A successful
check already attached to the pull request head allowed the gate to pass without
rerunning the suite; otherwise Actions ran the same suite. This let Dependabot,
`hikaevi/*` and dogfooding pull requests merge through the same quality gate.
Tag releases accepted a successful `quality-gate` run on main.

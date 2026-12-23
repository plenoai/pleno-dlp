Owners: architect, qa

Pushes to main no longer repeat the quality suite when the merged pull request
already passed it on the same tree. `reuse-pr-gate.sh` proves this from git objects
and GitHub's run records and falls back to the suite on any doubt.

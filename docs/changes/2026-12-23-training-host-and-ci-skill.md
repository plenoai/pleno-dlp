Owners: architect, qa

Training defaults to RunPod and may also run on the Mac Studio (owner,
2026-12-12), so the local `make train*` targets warn about memory instead of
refusing without `LOCAL=1`. The `go-workspace-bootstrap` skill points to
`quality-gate.yml` instead of a template that ran the full race suite on every
pull request, and names the runner labels that the policy test pins. The GPU
runbook uses a RunPod image tag that exists.

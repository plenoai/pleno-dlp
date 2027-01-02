Owners: architect, core-engineer, qa

Import plenoai/pleno-anonymize with its history into `anonymize/` (git subtree)
so the standalone repository can be archived. Its CI, PyPI, Presidio-extras,
and Hugging Face model workflows move to `.github/workflows/anonymize-*.yml`,
path-filtered to `anonymize/**`, on GitHub-hosted runners, with tag triggers
renamed to `anonymize-sdk/v*`, `anonymize-presidio-extras/v*`, and
`anonymize-model/v*` so they never collide with the Go release `v*`. The
initial monorepo workflow placed Fly deployment under `anonymize/`; a later
change removed the deployment job. The website is build-checked only.
`local-quality.sh` now runs the anonymize uv/ruff/pytest suite, dependabot
covers `/anonymize` (uv) and `/anonymize/website` (npm), and `pleno-dlp
pii-server --source` accepts `git+<URL>#subdirectory=<dir>` (validated to stay
inside the checkout), resolves a local pleno-dlp checkout to `anonymize/`, and
fetches warm caches from the source URL instead of the cached `origin`. The
default source stays pinned to the pleno-anonymize `v0.1.0` tag.

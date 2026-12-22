Owners: architect, qa

Replace the Scalar API reference in `anonymize/website` with a page generated from `public/openapi.json`, with tests that fail on missing content or unsupported syntax. Drop the dependencies and overrides that Scalar required, which also repairs the lockfile mismatch left by #1186. Pin pnpm through `packageManager`, and run the website install, build, and tests in the local quality suite so that the required `quality-gate` check covers dependency updates (#1183).

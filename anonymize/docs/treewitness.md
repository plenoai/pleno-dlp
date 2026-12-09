This workspace lives in `anonymize/` of plenoai/pleno-dlp and shares that
repository's local quality record. Run `bash .github/scripts/local-run.sh run`
from the repository root after committing; `.github/scripts/local-quality.sh`
includes the anonymize uv lock, ruff, and pytest checks. Follow the record and
signing steps in the root `CLAUDE.md`.

There is no CD: workflows may not use GitHub secrets or token
authentication, so the Fly server and Hugging Face model uploads are not
deployed from CI.

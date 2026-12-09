This workspace lives in `anonymize/` of plenoai/pleno-dlp and shares that
repository's local quality record. Run `bash .github/scripts/local-run.sh run`
from the repository root after committing; `.github/scripts/local-quality.sh`
includes the anonymize uv lock, ruff, and pytest checks. Follow the record and
signing steps in the root `CLAUDE.md`.

On main, `.github/workflows/anonymize-ci.yml` deploys to Fly only after the
official Treewitness App (ID 6070083) reports `Treewitness / local-quality`
success on the pushed commit SHA.

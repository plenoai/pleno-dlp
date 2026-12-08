Owners: detector-engineer, qa

The GitHub detector now matches OAuth (`gho_`) and user-to-server (`ghu_`) tokens with CRC32 checksum rejection, and pre-2021 40-hex tokens assigned to a GitHub-named key (e.g. `GITHUB_TOKEN=`), so bare commit SHAs stay out; all are verified via `/user`.

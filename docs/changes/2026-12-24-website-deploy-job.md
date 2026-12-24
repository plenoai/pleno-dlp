Owners: architect, qa

Split `website.yml` into a `build` job that uploads the Pages artifact and a
`deploy` job that only runs `actions/deploy-pages`. In a single job,
`deploy-pages` listed the run's artifacts under a second after the upload and
found none in runs #49 and #50. The write permissions and the OIDC token now
belong to `deploy` alone, and a failed deployment can be re-run without
uploading a second `github-pages` artifact.

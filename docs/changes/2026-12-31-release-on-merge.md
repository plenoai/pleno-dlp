Owners: architect, qa

Release from a merged change of `VERSION`. `tag-release.yml` runs after a
successful main-push `quality-gate`, tags the commit when the version has no tag
yet, and dispatches `release.yml` on the tag, because a tag created with
`GITHUB_TOKEN` fires no push event. `release.yml` keeps its file name,
environment, and tag ref, so signature identities and PyPI trusted publishing
are unchanged, and it skips a dispatch on any ref other than a version tag.
Set `VERSION` to 0.79.0.

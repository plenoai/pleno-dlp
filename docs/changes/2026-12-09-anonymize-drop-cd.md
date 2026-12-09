Owners: architect

Remove the anonymize Fly deploy job (and its Treewitness gate script) and `anonymize-release-model.yml`: workflows may not use GitHub secrets or token authentication, so `FLY_API_TOKEN` and `HF_TOKEN` are no longer referenced. PyPI releases stay on OIDC trusted publishing.

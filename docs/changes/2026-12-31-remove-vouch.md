Owners: architect

Remove the Vouch workflow, its trust list, and its message template. GitHub now
restricts pull request creation to collaborators in the repository settings, so
the workflow is redundant for pull requests, and its `pull_request_target` runs
no longer started. Issues stay open to everyone and are no longer closed
automatically.

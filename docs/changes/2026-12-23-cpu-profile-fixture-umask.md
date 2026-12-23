Owners: qa

The CPU profile preservation tests in `cmd/pleno-dlp/cmd` set and check their
fixture's 0640 mode explicitly, so they no longer fail under a private umask
such as 077. The assertions and the product's output permissions are unchanged.

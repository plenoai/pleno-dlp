Owners: architect

Stop the hosted anonymize service. `anonymize/fly.toml` sets `auto_start_machines = false`, so a request no longer wakes a stopped machine after the next deploy, and the README and the playground say that the hosted API is stopped and point to the local CLI. The Fly app and its data are kept.

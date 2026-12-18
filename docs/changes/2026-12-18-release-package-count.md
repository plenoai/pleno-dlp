Owners: architect, qa

The release `finalize` job expected seven binding packages after the Node
binding was withdrawn; it now expects the six wheels, and a `tests/ci` check
derives the count from `release-packages.py` so the two cannot drift.

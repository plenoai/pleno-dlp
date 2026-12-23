Owners: core-engineer, qa

Remove every component of a recognized path from crash and feedback
diagnostics, not only its known prefix: `$HOME/project/file` becomes
`$HOME/[PATH]`, and paths with spaces, quotes, Unicode, drive letters, or UNC
roots are masked through the file name. Package-relative stack frames are kept.
A main-goroutine panic is now reprinted on stderr from the redacted report, and
the crash notice no longer says "not saved" when the per-crash file was written.
Runtime-owned panic output depends on `-trimpath` and is documented as such. The
report schema, permissions, exit codes, and upload policy are unchanged.

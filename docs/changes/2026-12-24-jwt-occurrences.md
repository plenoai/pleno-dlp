Owners: detector-engineer, qa

The JWT detector reports every occurrence with its byte range to the engine, so
an inline allowance on one line no longer hides the same token on other lines.
`FromData` still returns distinct values (#1135).

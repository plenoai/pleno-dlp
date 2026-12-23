Owners: core-engineer, qa

Document that crash and feedback diagnostics trust only schema field names and
registered command and flag names, and that no current caller holds separate
labels and values inside `message` or `stack`. Free text such as ` /contact: `
therefore stays conservatively masked as a path. Local-persistence tests cover
schema labels, forged labels, Unix and Windows paths, and personal information.
Redaction behavior and the report schemas are unchanged.

Owners: detector-engineer, qa

End a builtin PII name field where another field label or a department follows
the name, which v0.76.0 dropped and which lowered the density of nearby phone
findings below `--fail-on high` (#1137). Diagnostics also mask names in
department, division and team name fields. Department, duty and shared-desk
labels (#1121) and ordinary words before an English predicate, such as 仕様は
and 本件が (#1127), are no longer names. Address fields keep a lot number after
a wide space and a US locality on the next line (#1126). The Japanese prose
scan does less repeated work with identical findings (#1134).

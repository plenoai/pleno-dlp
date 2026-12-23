Owners: detector-engineer, qa

The catalog tests now cover the configured runtime formats instead of formats
rebuilt from the generated rules. Every rule ID, extra rules included, must
have a fixture and a registration that matches its declaration, and each
format must fire on its own fixture both alone and through its registered host
or extension, attributed to its own ID; a sibling's match no longer counts.
`scripts/kingfisher-catalog.py` fails when it cannot synthesize a positive
fixture instead of omitting the rule. Detection and reporting are unchanged.

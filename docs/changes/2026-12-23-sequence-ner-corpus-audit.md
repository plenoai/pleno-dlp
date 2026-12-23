Owners: core-engineer, qa

Add a corpus audit and a template-disjoint split to the experimental Go
sequence tagger (`sequence.Audit`, `sequence.Partition`, and `-audit`, `-split`
and `-test` on `pleno-ner-train`). Training now stops unless train, dev and test
share no text, masked template or template family, and every language has the
minimum independent negatives and `PERSON`/`ADDRESS` contexts in each split. The
deterministic report lists counts and normalized overlaps without corpus text.
`pkg/piiengine/sequence/README.md` records the metrics required before any model
promotion. Scanner defaults, weights and the release review gate are unchanged.

Owners: detector-engineer, qa

The `builtin` PII engine now treats a first-person subject (私は, わたしは, 僕は,
俺は, 当方は, or the same words with 、) followed by a name and a copula as a name
introduction. Since the copula alone cannot separate a name from an ordinary
predicate, the name must start with a surname from a new built-in list, and
place or role continuations such as 山口出身 are rejected. 私、学生です and similar
sentences no longer produce a PERSON finding. Bare 江頭です without a subject
remains undetected.

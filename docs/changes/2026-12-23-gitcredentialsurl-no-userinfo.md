Owners: detector-engineer, qa

The `GitCredentialsURL` credential-store fallback no longer reports a one-line
URL that has no userinfo. When the last `@` comes after the first `/`, `?` or
`#` and the text before that delimiter is a complete host or `host:port`
(DNS-style name, IPv4 address or bracketed IPv6 literal; decimal port in
0-65535), the `:` and `@` belong to the path, query or fragment, and the host,
port and path are not split into a user and password. Lines whose authority
already carries an `@`, and ambiguous lines whose text before the first
delimiter is not a complete host or `host:port`, are split as before, so legacy
credential-store lines with a raw `#`, `/`, `?` or extra `@` in the password
keep their user, password, host and position. The package comment records this
policy and its cost: a line such as `deploy:8080/x@host` now reads as a plain
URL. Fixed synthetic tests cover both sides through `FromData` and
`FromReader`; the randomized line-reference test is unchanged.

Owners: core-engineer, qa

The `anonymize` supervisor sends one `/api/analyze` request at a time
(`Config.MaxInFlight`, default 1), so released Japanese pipelines no longer
fail concurrent scan workers with `Already borrowed`. Engine error messages
carry the status code and body size instead of the response body, which could
echo scanned text into coverage entries; an `Already borrowed` response matches
`ErrEngineConcurrency`. `concurrency_test.go` compares 1 and 4 concurrent
callers on the same synthetic texts. No Python package changes.

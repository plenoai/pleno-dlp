Owners: architect, qa

Harden remote image fetching in the anonymize server's API proxies. The connection now goes to the address that the SSRF guard validated, so a DNS answer that changes between the check and the request (DNS rebinding) cannot reach an internal host; environment proxies are ignored for these fetches. The guard rejects every non-global address, including `100.64.0.0/10`. Images are limited to 10 MiB, both fetched and inline: the proxies answer 413 and `/api/redact` answers 422 above the limit. A blocked image URL is now reported as 400 instead of 500.

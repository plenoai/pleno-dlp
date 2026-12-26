Owners: architect

Deploy `anonymize/website` with the pleno-dlp Pages site at `https://plenoai.com/pleno-dlp/anonymize/`. `website.yml` had published only `website/`, so changes to the anonymize site never went live. Each route gets its own `index.html`, because Pages returns 404 for a client-side path opened directly. The archived `plenoai/pleno-anonymize` repository still serves the old copy at `/pleno-anonymize/` until its Pages site redirects here or is turned off. The hosted API stays stopped.

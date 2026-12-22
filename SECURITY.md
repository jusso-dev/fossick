# Security

## Reporting a problem

Please use [private vulnerability reporting](https://github.com/jusso-dev/fossick/security/advisories/new) rather than a public issue. A package that crashes, stalls or misleads Fossick counts.

Missed detections are welcome as ordinary issues, unless the example is live malware. In that case report it privately.

## How packages are handled

An extension under review may be built to attack or fool the tool reviewing it. The full list of threats and controls is in [THREAT_MODEL.md](THREAT_MODEL.md), and [tests/hostile.test.ts](tests/hostile.test.ts) holds a working example of each trick.

- Nothing from a package is ever run. Scripts are parsed, and all text is rendered as text.
- Archives have limits on file count, file size and total size. An entry can't unpack past the size it declares, and contents that don't match the archive's own checksum or names are reported.
- Files are treated as code because of how they are loaded, not what they are called. Code that is too large or won't parse is a finding, not a silence.
- Analysis runs in a web worker with no network access. It is stopped after a minute without progress, or five minutes in total.
- Links from a package or a saved report are only clickable when they are `http` or `https`. Addresses found in code are never links.
- Saved reports are checked for shape before they are shown, and marked as unproven, because anyone can edit one.
- Characters that a spreadsheet would treat as a formula or a new column are neutralised in CSV files.

## The back end

- It accepts a store name and a 32-letter ID, nothing else. It follows redirects by hand and only to known store hosts.
- Lookups need a Turnstile check first, which gives a pass for 15 minutes. The pass is signed, and tied to one network and one hostname. If the check can't be verified, the answer is no.
- Lookups are limited per network, per block of neighbouring networks, and overall. Cloudflare counts these per location, so treat them as approximate.
- It refuses requests from other websites, stores nothing and has request logging turned off.
- A looked-up package is only used if the store's signature checks out in the browser.

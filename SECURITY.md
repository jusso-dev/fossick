# Security

## Reporting a problem

Please use [private vulnerability reporting](https://github.com/jusso-dev/fossick/security/advisories/new) rather than a public issue. A package that crashes, stalls or misleads Fossick counts.

Missed detections are welcome as ordinary issues, unless the example is live malware. In that case report it privately.

## How packages are handled

An extension under review may be built to attack the tool reviewing it.

- Nothing from a package is ever run. Scripts are parsed, and all text is rendered as text.
- Archives have limits on file count, file size and total size. An entry can't unpack past the size it declares.
- Analysis runs in a web worker. If it makes no progress for a minute, the worker is stopped and replaced.
- Links from a package or a saved report are only clickable when they are `http` or `https`. Addresses found in code are never links.
- CSV cells that a spreadsheet would run as a formula are neutralised.
- A content security policy blocks inline script and limits connections to this site and `addons.mozilla.org`. It covers the worker as well.

## The back end

The Worker accepts a store name and a 32-letter ID, nothing else. It follows redirects by hand and only to known store hosts, refuses requests from other websites, limits lookups per address, and stores nothing.

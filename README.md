# Fossick

Dig into a browser extension before you trust it.

Fossick audits Chrome, Edge and Firefox extensions. Give it a store link, an ID, a package file or your whole Extensions folder, and it shows what each extension can reach, what its code does, and where to look closer. It fills the gap left when CRXcavator shut down.

**Use it at [fossick.middler.io](https://fossick.middler.io)**, or run it yourself.

![A Fossick report for a sample extension, showing access and code scores](docs/report.png)

## What it checks

| Area | What you get |
| --- | --- |
| Signature | Verifies CRX3 signatures in the browser, so you know the package came from the Chrome or Edge store and hasn't changed since |
| Site access | Every host pattern, how much of the web it covers, and whether it reaches mail, cloud or sign-in pages |
| Permissions | What each one allows, dangerous pairs such as cookies plus every site, and permissions the code never mentions |
| Code | Every script is parsed, not just searched: remote code, `eval`, obfuscation, hidden addresses, bulk cookie reads, key listeners, disabling other extensions and more, each with a file and line |
| Network | Outside addresses in the code, with webhooks, tunnels, bare IP addresses and session recorders flagged |
| Libraries | Known vulnerabilities in bundled libraries, from [RetireJS](https://github.com/RetireJS/retire.js) |
| Changes | A comparison of two versions, which is how most extension takeovers show up |

Reports can be saved as JSON and opened again later, or saved as Markdown. A list of extensions can be saved as CSV, or as `ExtensionInstallAllowlist` and `ExtensionInstallBlocklist` policy for Chrome and Edge.

## Privacy

- The analysis runs in your browser. Files and folders you add are never uploaded.
- Google and Microsoft don't let web pages read their store downloads. When you look up a Chrome or Edge ID, a small [Cloudflare Worker](worker/index.ts) fetches the package and store listing and passes them on. It sees the ID, keeps nothing and does no analysis.
- The page only accepts a looked-up package if that store signed it and the ID matches, so nobody along the way, including the Worker, can swap it.
- The first Chrome or Edge lookup runs a [Cloudflare Turnstile](https://www.cloudflare.com/products/turnstile/) bot check. That loads a script from `challenges.cloudflare.com`, and Cloudflare sees your IP address and browser signals. If you only audit files, or only look up Firefox add-ons, it never loads.
- Firefox add-ons come straight from Mozilla.
- There are no accounts, cookies or analytics. A content security policy limits the page to its own site, `addons.mozilla.org` and the Turnstile check. The code that reads your files runs in a separate worker with no network access at all.

## How scoring works

There are two scores out of 100, because "could do harm" and "looks harmful" are different questions.

- **Access** is what the extension could do, now or after a bad update.
- **Code** is what the package contains that needs a closer look.

Each finding adds points: critical 45, high 20, medium 8, low 2. Optional permissions count for half. The total becomes a score with `100 × (1 − e^(−points / 60))`, so each extra point moves it less. From 75 is very high, from 50 high, from 25 moderate. The overall level is the higher of the two, except that a critical finding in the code, such as a failed signature check, always makes it very high.

The severities are this project's own judgement, not CRXcavator's formula, and scores are not comparable with old CRXcavator numbers. They live in [permissions.ts](src/engine/permissions.ts), [rules.ts](src/engine/rules.ts) and [score.ts](src/engine/score.ts). Pull requests that argue for a change are welcome.

## Limits

- A high score is not proof of malice. A good ad blocker scores high because it needs broad access.
- A low score is not proof of safety. Fossick reads code without running it. It can miss behaviour that is well hidden, decided by a server, or inside WebAssembly.
- Firefox signatures are noted but not verified. Firefox downloads are checked against Mozilla's published checksum instead.
- Library detection depends on version markers that some build tools remove.
- Store listing details for Chrome are read from the public page, and will go missing if Google changes its layout.

## Run it yourself

You need Node 22.12 or later and pnpm.

```sh
pnpm install
pnpm dev                          # local app, with store lookups
pnpm scan extension.crx           # the same engine on the command line
pnpm scan extension.crx --json

pnpm test                         # unit tests
pnpm exec playwright install chromium
pnpm test:e2e                     # browser tests against the production build
LIVE=1 pnpm test:e2e              # also contact the real stores

pnpm update:retire                # refresh the vulnerable library data
```

To deploy your own copy to Cloudflare Workers:

1. Create a [Turnstile widget](https://dash.cloudflare.com/?to=/:account/turnstile) for your hostname.
2. Put its sitekey and your domain under `production` in [cloudflare.config.ts](cloudflare.config.ts).
3. Run `pnpm run deploy`.
4. Store the widget's secret on the Worker as `TURNSTILE_SECRET`. Lookups stay closed until it is set.

The engine in `src/engine` has no dependency on the page or on Cloudflare. It takes a package and returns a JSON report.

## Security

Extensions are treated as hostile input. See [SECURITY.md](SECURITY.md) for how, and for how to report a problem. [THREAT_MODEL.md](THREAT_MODEL.md) lists what could go wrong, what stops it, and what is still open.

## Licence

[MIT](LICENSE). Third-party data and fonts are listed in [NOTICE](NOTICE). Fossick is an independent project and is not connected with CRXcavator, Cisco or Duo.

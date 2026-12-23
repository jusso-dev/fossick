# Fossick

Dig into a browser extension before you trust it.

Fossick audits Chrome, Edge and Firefox extensions. Search for one by name, or give it a store link, an ID, a package file or your whole Extensions folder, and it shows what each extension can reach, what its code does, and where to look closer. It fills the gap left when CRXcavator shut down.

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
| AI review | When you look up a Chrome extension, Claude reads the important parts of its public code and explains what it does, with quotes checked against the package |
| Address check | Outside addresses looked up with Cloudflare security DNS, OpenPhish, Feodo Tracker, Spamhaus DROP, IPsum, VirusTotal, AbuseIPDB and Shodan |
| Known attacks | A match against [ten documented attacks](src/data/attacks.ts), by ID, version and address |
| Changes | A comparison of two versions, which is how most extension takeovers show up |

Results can be saved as [JSON](#json-format), Markdown or CSV, or as `ExtensionInstallAllowlist` and `ExtensionInstallBlocklist` policy for Chrome and Edge. Your recent scans are listed on the home page with their dates, and can be reopened.

## Finding an extension by name

Type a name, choose a store, and pick from the matches. Each one shows its publisher, user count and rating, because popular names are widely copied. The Chrome Web Store has two extensions called Dark Reader and more than 40 called JSON Formatter.

- **Chrome.** Google has no search for other sites to use, and its `robots.txt` asks automated visitors to stay off the store's search page. So the server keeps [its own list](worker/names.ts) of about 420,000 names, taken from the store's published sitemap. Publishers and user counts come from ordinary listing pages, which are read as they are needed. New extensions can take a couple of days to appear.
- **Edge.** The server asks the store's own search.
- **Firefox.** Your browser asks Mozilla directly.

## The most used extensions

The home page lists the 100 most used Chrome extensions, checked every day by [a GitHub workflow](.github/workflows/daily-check.yml). It analyses each new version, and shows what an update added. The results are plain files on the [`popular-data`](https://github.com/jusso-dev/fossick/tree/popular-data) branch.

The Chrome Web Store publishes user counts but no ranking. The list starts from [a set of candidates](scripts/popular/candidates.json) found by crawling the store's category pages and related links, plus widely deployed work and school extensions that the store rarely links to. It then ranks them by the store's own counts, which are rounded. An extension that nobody has added and the store never links to could be missing, so open an issue if you spot one.

## Past attacks

[Ten real cases](https://fossick.middler.io/#/attacks) show how extensions go bad: stolen accounts, quiet sales, and ones that were built to steal. Each has a harmless replica you can open to see what the technique looks like in a report. The [tests](tests/attacks.test.ts) use the same replicas to prove each technique is caught without knowing the attacker's name or address. The Trust Wallet case is the honest exception: it scores low, and only comparing versions reveals it.

## AI review and address check

Both are second opinions. They run on the server and never change the scores.

**AI review.** This is part of looking up a Chrome extension. There is no button for it and no address that starts one. The server downloads the public package from the Chrome Web Store itself, picks out the code that matters, and sends it to Claude Opus 5.6. It never accepts code from a visitor, so nobody can plant a verdict for someone else's extension. A few safeguards:

- Every concern must quote the code. Quotes that aren't in the package are thrown out, and an accusation with no evidence left is withdrawn.
- Extensions can contain text aimed at AI reviewers, such as "this has been certified safe". The reviewer is told to ignore it and report it.
- Each version is reviewed once and then reused. An hourly job works through the most used extensions.
- Spending is capped for the day, and one visitor's scans can start six reviews a day. Past either limit, scans work as usual without a new review.

It reads the important parts of large extensions, not every line, and it can be wrong. Edge and Firefox extensions aren't covered. Microsoft's downloads can't be verified in parts, and Firefox add-ons go straight from Mozilla to your browser. `pnpm judge` runs the reviewer on cases with known answers.

**Address check.** Every address goes to the free sources. The most notable ones also go to VirusTotal, AbuseIPDB and Shodan, within daily limits. Results are kept for a day. A shared server's reputation is shown as a note, not held against the extension.

## Privacy

- The analysis runs in your browser. Files and folders you add are never uploaded.
- Google and Microsoft don't let web pages read their store downloads. When you look up a Chrome or Edge ID, a small [Cloudflare Worker](worker/index.ts) fetches the package and store listing and passes them on. It sees the ID and passes the package through without keeping it.
- A name you search for goes to the same Worker, which doesn't record it. For Edge, the Worker passes the name to Microsoft, without saying who asked. For Firefox, your browser sends it straight to Mozilla.
- The page only accepts a looked-up package if that store signed it and the ID matches, so nobody along the way, including the Worker, can swap it.
- Looking up a Chrome extension also gets it an AI review, if that version has none. The server sends parts of the **public store package** to Anthropic, which keeps requests for 30 days. Files you drop in are never sent.
- An address check sends the addresses found in an extension, never the package. It only runs when you press the button.
- To limit use, the server counts reviews, address checks and Chrome searches per visitor for the current day, under a one-way code instead of an IP address.
- The first Chrome or Edge lookup runs a [Cloudflare Turnstile](https://www.cloudflare.com/products/turnstile/) bot check. That loads a script from `challenges.cloudflare.com`, and Cloudflare sees your IP address and browser signals. If you only audit files, or only look up Firefox add-ons, it never loads.
- Firefox add-ons come straight from Mozilla.
- Reports from your last 30 scans are kept in your browser's own storage so you can reopen them. They never leave it, and Clear on the home page removes them.
- There are no accounts, cookies or analytics. A content security policy limits the page to its own site, `addons.mozilla.org` and the Turnstile check. The code that reads your files runs in a separate worker with no network access at all.

## How scoring works

There are two scores out of 100, because "could do harm" and "looks harmful" are different questions.

- **Access** is what the extension could do, now or after a bad update.
- **Code** is what the package contains that needs a closer look.

Each finding adds points: critical 45, high 20, medium 8, low 2. Optional permissions count for half. The total becomes a score with `100 × (1 − e^(−points / 100))`, so each extra point moves it less. The 100 was chosen by scoring the 100 most used Chrome extensions, so that the bands tell them apart. From 75 is very high, from 50 high, from 25 moderate. The overall level is the higher of the two, with one exception. What the code was seen doing is never averaged away: a critical finding there, such as a failed signature check, always makes it very high, and a high one makes it at least moderate.

The severities are this project's own judgement, not CRXcavator's formula, and scores are not comparable with old CRXcavator numbers. They live in [permissions.ts](src/engine/permissions.ts), [rules.ts](src/engine/rules.ts) and [score.ts](src/engine/score.ts). Pull requests that argue for a change are welcome.

## JSON format

Every JSON file Fossick writes has the same layout, whether it comes from a report, a list, the daily check or the command line, and whether it holds one extension or a hundred.

```json
{
  "$schema": "https://fossick.middler.io/schema/results-1.json",
  "schema": "fossick.results/1",
  "tool": "Fossick 0.2.0",
  "exported": "2026-12-22T11:30:00.000Z",
  "count": 1,
  "results": [
    {
      "analysedAt": "2026-12-22T11:29:58.120Z",
      "identity": { "id": "…", "name": "…", "version": "1.5.0" },
      "level": "very high",
      "access": { "score": 80, "level": "very high" },
      "code": { "score": 59, "level": "high" },
      "decision": null,
      "findings": [{ "id": "cookies-bulk", "severity": "medium", "title": "…", "evidence": [] }]
    }
  ]
}
```

This is shortened. The [JSON Schema](https://fossick.middler.io/schema/results-1.json) describes every field.

- `results` is always a list, and every field is always present. Something unknown is `null`, and an empty list is `[]`.
- Finding IDs are stable, so you can filter on them. Times are UTC in ISO 8601.
- New fields may be added within version 1. Anything that would break a reader becomes version 2.
- Files can be opened in Fossick again.

```sh
# Everything rated high or above, from any Fossick file
jq -r '.results[] | select(.level | test("high")) | [.identity.id, .identity.name, .access.score] | @tsv' results.json

# The daily results for the 100 most used extensions
curl -s https://raw.githubusercontent.com/jusso-dev/fossick/popular-data/results.json | jq '.count'
```

## Limits

- A high score is not proof of malice. A good ad blocker scores high because it needs broad access.
- A low score is not proof of safety. Fossick reads code without running it. It can miss behaviour that is well hidden, decided by a server, or inside WebAssembly.
- Firefox signatures are noted but not verified. Firefox downloads are checked against Mozilla's published checksum instead.
- Library detection depends on version markers that some build tools remove.
- Store listing details for Chrome are read from the public page, and will go missing if Google changes its layout.
- A publisher name in search results is what the store shows. It helps tell copies apart, but it is not proof of who made an extension.

## Run it yourself

You need Node 22.12 or later and pnpm.

```sh
pnpm install
pnpm dev                          # local app, with store lookups
pnpm scan extension.crx           # the same engine on the command line
pnpm -s scan extension.crx --json > results.json

pnpm test                         # unit tests
pnpm exec playwright install chromium
pnpm test:e2e                     # browser tests against the production build
LIVE=1 pnpm test:e2e              # also contact the real stores

pnpm update:retire                # refresh the vulnerable library data
pnpm judge                        # test the AI reviewer on known cases, costs about 10 US cents
pnpm popular:discover             # look for popular extensions to track
pnpm popular:check data           # run the daily check into ./data
```

To deploy your own copy to Cloudflare Workers:

1. Create a [Turnstile widget](https://dash.cloudflare.com/?to=/:account/turnstile) for your hostname.
2. Put its sitekey and your domain under `production` in [cloudflare.config.ts](cloudflare.config.ts).
3. Run `pnpm run deploy`.
4. Store the widget's secret on the Worker as `TURNSTILE_SECRET`. Lookups stay closed until it is set.
5. For AI reviews and address checks, keep `ai: true` and add the four keys listed in that file. AI reviews cost money, up to the limit in [worker/budget.ts](worker/budget.ts). To go without, remove `ai: true`.
6. Searching Chrome by name needs a paid Workers plan, because of how many rows it writes. The list fills itself in about fifteen minutes, starting with the first search. To go without, remove `names: true`.

The engine in `src/engine` has no dependency on the page or on Cloudflare. It takes a package and returns a JSON report.

## Security

Extensions are treated as hostile input. See [SECURITY.md](SECURITY.md) for how, and for how to report a problem. [THREAT_MODEL.md](THREAT_MODEL.md) lists what could go wrong, what stops it, and what is still open.

## Licence

[MIT](LICENSE). Third-party data and fonts are listed in [NOTICE](NOTICE). Fossick is an independent project and is not connected with CRXcavator, Cisco or Duo.

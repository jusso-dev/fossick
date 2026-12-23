# Threat Model: Fossick

- **Version / Commit:** `0.2.0`
- **Last Updated:** `2026-12-23`
- **Mode:** `update`
- **Loaded Overlays:** TypeScript, CI/CD supply chain, Cloudflare Workers
- **Companion Machine Spec:** `threat-model.json`

Made with the [STRIDE threat model skill](https://github.com/jusso-dev/stride-threat-model-skill), then checked by a separate adversarial review that ran working attacks against the engine. Update it when a trust boundary changes.

## Scope

Everything in this repository: the page, the analysis engine, the Cloudflare Worker and CI.

- **In Scope:** `src/app`, `src/engine`, `worker`, `public/_headers`, `cloudflare.config.ts`, `scripts/popular`, `.github/workflows`
- **Primary Deployment Target:** Cloudflare Workers with static assets
- **Audit Integration:** Entry points, boundaries and open threats below can be read by automated reviewers through `threat-model.json`.

What matters most is that the verdict can be trusted. A hostile extension that gets a clean report does more harm here than an outage.

## Assets

| Asset ID | Asset | Classification | Storage / Location | Security Objective |
| --- | --- | --- | --- | --- |
| A-01 | The verdict: findings, scores and signature result | Critical output | `src/engine/analyse.ts` | Integrity |
| A-02 | Packages and folders a user adds | May be confidential | Browser memory only | Confidentiality |
| A-03 | Turnstile secret, which also signs passes | Secret | Worker secret `TURNSTILE_SECRET` | Confidentiality |
| A-04 | Worker request allowance and reputation with the stores | Operational | `cloudflare.config.ts` | Availability |
| A-05 | The deployed site | Critical | Cloudflare | Integrity |

### Actors & Entry Points

| Actor | Privilege Level | Entry Points (Code Paths) | Auth Mechanism |
| --- | --- | --- | --- |
| Extension author | None, controls the package | `src/engine/analyse.ts` | None, treated as hostile |
| Person sending a saved report | None, controls the JSON | `src/engine/export.ts` | None, marked as unproven |
| Anonymous internet user | None | `worker/index.ts` | Turnstile, then a signed pass |
| Contributor | Pull requests | `.github/workflows/ci.yml` | GitHub |
| Daily workflow | Writes the results branch | `.github/workflows/daily-check.yml` | GitHub token for one job |
| Maintainer | Deploys | `cloudflare.config.ts` | Cloudflare token outside this repository |

### Data Stores & External Dependencies

| Component | Type | Trust Level | Code Reference |
| --- | --- | --- | --- |
| Chrome Web Store and Edge Add-ons | Package downloads and listings | Untrusted until the signature verifies | `worker/index.ts` |
| Firefox Add-ons | API and downloads, straight from the page | Trusted over TLS, checksum compared | `src/app/stores.ts` |
| Anthropic API | AI reviews | Trusted provider, untrusted answers | `worker/review.ts` |
| Threat intelligence services | Address reputation | Third party opinions | `worker/intel.ts` |
| Cloudflare Turnstile | Bot check | Trusted third party | `worker/gate.ts` |
| RetireJS data | Library signatures | Reviewed copy | `src/data/retire.json` |
| Daily results | JSON files on the `popular-data` branch | Made by this repository's workflow, shape checked by the page | `scripts/popular/check.ts` |

The Worker keeps AI reviews of public packages, a day of address results and today's usage counts without IP addresses. There are no cookies. Recent scans are kept in the visitor's own browser storage. The daily results describe public extensions only.

## Trust Boundaries

| Boundary ID | Boundary | From -> To | Controls Expected |
| --- | --- | --- | --- |
| TB-1 | Package to analysis worker | Untrusted extension files enter the engine. Nothing in them may run, stall the browser or misrepresent itself. | Size limits, strict parsing, no network, time limits |
| TB-2 | Analysis result to page | Text from a package or a saved report is shown to the user and exported. | Text-only rendering, CSP, shape checks, safe exports |
| TB-3 | Internet to Worker API | Anyone can call /api on the public hostname. | Turnstile, signed pass, rate limits, strict routes |
| TB-4 | Worker to extension stores | The Worker fetches from Google and Microsoft and relays the bytes. | Host allowlist, manual redirects, signature check in the browser |
| TB-6 | Worker to AI and intelligence services | Untrusted package text goes to a language model, and addresses go to lookup services. | Server-fetched code only, fixed answer form, quote checks, spending limits |
| TB-5 | Source and CI to production | Dependencies, workflows and deploys decide what users run. | Pinned actions, read-only tokens, lockfile, no secrets in CI |

## Data Flow Diagram

```mermaid
flowchart LR
  subgraph TB1["TB-1 and TB-2: visitor's browser"]
    Files["Package or folder"] --> AW["Analysis worker, no network"]
    AW -->|"report as data"| Page["Page"]
    Saved["Saved report"] --> Page
    Page --> Export["JSON, Markdown, CSV, policy"]
  end
  subgraph TB3["TB-3: Cloudflare Worker"]
    API["/api/pass, /api/search, /api/package, /api/listing"]
    Limits["Rate limits"]
  end
  subgraph TB4["TB-4: outside services"]
    Stores["Chrome and Edge stores"]
    TS["Turnstile"]
    AMO["Firefox Add-ons"]
  end
  Page -->|"token, then signed pass"| API
  API --> Limits
  API -->|"ID, or a name for Edge"| Stores
  Stores -->|"sitemap and listing pages"| Names["List of Chrome names"]
  Names --> API
  Stores -->|"signed package"| API
  API -->|"bytes, unchanged"| Page
  Page -->|"bot check"| TS
  API -->|"verify token"| TS
  API -->|"code it fetched itself"| Claude["TB-6: Claude"]
  API -->|"addresses"| Intel["TB-6: threat intelligence"]
  Daily["Daily workflow"] -->|"results branch"| API
  Page --> AMO
```

## STRIDE Matrix

| STRIDE Category | Applicable Threat IDs | STRIDE+ Overlays Triggered | Summary / N/A Rationale |
| --- | --- | --- | --- |
| Spoofing | `TM-004`, `TM-005`, `TM-011`, `TM-013`, `TM-024`, `TM-028` | AI/LLM & Agentic, Cloud/IAM & Edge | Forged reports, borrowed identities and false passes. |
| Tampering | `TM-001`, `TM-002`, `TM-003`, `TM-015`, `TM-016`, `TM-018`, `TM-019`, `TM-020`, `TM-021`, `TM-023`, `TM-025` | AI/LLM & Agentic, Cloud/IAM & Edge, Supply Chain & CI/CD | The largest group: a package, lookup, export or build that isn't what it seems. |
| Repudiation | `TM-017` | None | No accounts and no request logs, by choice. |
| Information Disclosure | `TM-007`, `TM-008`, `TM-010`, `TM-014`, `TM-022`, `TM-027`, `TM-030` | Cloud/IAM & Edge, Supply Chain & CI/CD | Files under review, secrets, and the Worker's own network position. |
| Denial of Service | `TM-009`, `TM-012`, `TM-026`, `TM-029` | AI/LLM & Agentic, Cloud/IAM & Edge | Hostile packages in the browser and floods against the Worker. |
| Elevation of Privilege | `TM-006` | None | There are no user roles. The page itself is the privilege worth stealing. |

## Threat Register

### TM-001: Package shows reviewers different contents from what the browser installs

- **STRIDE:** Tampering
- **STRIDE+:** None
- **Trust Boundary:** TB-1: Package to analysis worker
- **Likelihood:** medium
- **Impact:** critical
- **Status:** mitigated
- **Attacker Control & Prerequisites:** The attacker builds the package. No access needed beyond getting someone to audit it.
- **Attack Chain:** Combined with a clean score, this gets a hostile extension approved.
- **Evidence:** `src/engine/archive.ts` (installedName, openZip), `src/engine/code.ts` (readings, scanHtml), `tests/hostile.test.ts`
- **Mitigation:** Files with two ASCII names are refused. Mismatched names, sizes and checksums, duplicates and extra records are findings. JavaScript is checked as both script and module when they could differ, and HTML is read with a browser-grade parser. New differences between parsers remain possible, so report them as security issues.

### TM-002: Code kept out of sight of the scanner

- **STRIDE:** Tampering
- **STRIDE+:** None
- **Trust Boundary:** TB-1: Package to analysis worker
- **Likelihood:** high
- **Impact:** high
- **Status:** mitigated
- **Attacker Control & Prerequisites:** The attacker names a script like data, pads it, or uses syntax the parser rejects.
- **Attack Chain:** Standalone
- **Evidence:** `src/engine/analyse.ts` (addScript, scanScript, scanIfCode), `src/engine/rules.ts` (codeFindings)
- **Mitigation:** A file is code if the manifest, a page or a script loads it as code, whatever its name. Unread, unparsed, missing and misnamed scripts are findings with points, so a gap can't look like a clean result.

### TM-003: Looked-up package swapped on the way

- **STRIDE:** Tampering
- **STRIDE+:** Cloud/IAM & Edge
- **Trust Boundary:** TB-4: Worker to extension stores
- **Likelihood:** low
- **Impact:** critical
- **Status:** mitigated
- **Attacker Control & Prerequisites:** Someone who controls the Worker, or the plain HTTP hop to Microsoft's download servers.
- **Attack Chain:** Swapped package, then a clean report under a trusted name.
- **Evidence:** `src/engine/crx.ts` (verifyCrx), `src/app/App.tsx` (run), `worker/index.ts` (fetchFrom)
- **Mitigation:** The browser verifies the CRX3 signatures itself and only accepts a lookup signed by the store that was asked, for the ID that was asked.

### TM-004: Forged or edited saved report

- **STRIDE:** Spoofing
- **STRIDE+:** None
- **Trust Boundary:** TB-2: Analysis result to page
- **Likelihood:** medium
- **Impact:** high
- **Status:** mitigated
- **Attacker Control & Prerequisites:** Anyone who can send a JSON file to a reviewer.
- **Attack Chain:** Standalone
- **Evidence:** `src/engine/export.ts` (readSavedReport, fits), `src/app/ReportView.tsx` (ReportView)
- **Mitigation:** Reports opened from a file carry a notice that scores and the signature result can be edited, and to analyse the package again. Reports are not signed, because a key inside a public page would prove nothing.

### TM-005: Extension passes itself off as another

- **STRIDE:** Spoofing
- **STRIDE+:** None
- **Trust Boundary:** TB-1: Package to analysis worker
- **Likelihood:** medium
- **Impact:** medium
- **Status:** mitigated
- **Attacker Control & Prerequisites:** The attacker chooses the name, folder and manifest.
- **Attack Chain:** Wrong ID in an allowlist policy.
- **Evidence:** `src/engine/analyse.ts` (plain, idFromKey), `src/engine/crx.ts` (verifyCrx), `src/engine/export.ts` (toPolicy)
- **Mitigation:** Text-direction and invisible characters are stripped from names. CRX IDs come from the signing key. Unsigned packages say that nothing proves the ID. Similar-looking names are still possible, so check the ID.

### TM-006: Script from a package or saved report runs in the page

- **STRIDE:** Elevation of Privilege
- **STRIDE+:** None
- **Trust Boundary:** TB-2: Analysis result to page
- **Likelihood:** low
- **Impact:** high
- **Status:** mitigated
- **Attacker Control & Prerequisites:** The attacker controls every string in a package or saved report.
- **Attack Chain:** Page access would expose other files the user has added.
- **Evidence:** `src/app/ui.tsx` (OutLink), `src/engine/export.ts` (readSavedReport), `public/_headers`
- **Mitigation:** React renders all values as text, there is no raw HTML, links must be http or https, and the content security policy blocks inline script.

### TM-007: Files under review leave the browser

- **STRIDE:** Information Disclosure
- **STRIDE+:** None
- **Trust Boundary:** TB-1: Package to analysis worker
- **Likelihood:** low
- **Impact:** high
- **Status:** mitigated
- **Attacker Control & Prerequisites:** Needs a flaw in the engine or one of its parsers.
- **Attack Chain:** Parser flaw plus network access.
- **Evidence:** `public/_headers`, `src/app/analysis.worker.ts`, `e2e/app.spec.ts`
- **Mitigation:** The worker that reads files is served with a policy of default-src 'none', so it can't make any request. A browser test checks this from inside the worker.

### TM-008: Turnstile's script runs in the page after a lookup

- **STRIDE:** Information Disclosure
- **STRIDE+:** Supply Chain & CI/CD
- **Trust Boundary:** TB-2: Analysis result to page
- **Likelihood:** low
- **Impact:** medium
- **Status:** accepted
- **Attacker Control & Prerequisites:** Needs Cloudflare's Turnstile script to be compromised.
- **Attack Chain:** Standalone
- **Evidence:** `src/app/gate.ts` (loadTurnstile), `public/_headers`
- **Mitigation:** Accepted. Cloudflare already serves the whole site, so this adds no new party. The script only loads on the first Chrome or Edge lookup, never for files. For the most sensitive packages, use a fresh tab and drop the file in.

### TM-009: Package freezes or crashes the browser

- **STRIDE:** Denial of Service
- **STRIDE+:** None
- **Trust Boundary:** TB-1: Package to analysis worker
- **Likelihood:** medium
- **Impact:** medium
- **Status:** mitigated
- **Attacker Control & Prerequisites:** The attacker builds a package that expands, nests or repeats.
- **Attack Chain:** Losing other results in the same tab.
- **Evidence:** `src/engine/archive.ts` (LIMITS), `src/app/client.ts` (watch, replaceWorker), `src/app/analysis.worker.ts` (VIEW), `src/app/Tabs.tsx` (ROWS)
- **Mitigation:** Limits on files, sizes, manifest length and table rows. The worker is replaced after a minute without progress or five minutes in total. The source viewer receives a window of a large file, never all of it.

### TM-010: Worker used as an open proxy or to reach internal hosts

- **STRIDE:** Information Disclosure
- **STRIDE+:** Cloud/IAM & Edge
- **Trust Boundary:** TB-4: Worker to extension stores
- **Likelihood:** low
- **Impact:** high
- **Status:** mitigated
- **Attacker Control & Prerequisites:** Any caller controls the store name and ID. A store controls its redirects.
- **Attack Chain:** Standalone
- **Evidence:** `worker/handle.ts` (handle, fetchFrom, STORES), `worker/search.ts` (searchEdge), `tests/tools.test.ts`
- **Mitigation:** The package and listing routes only match a known store and 32 letters from a to p. A search sends its text to one fixed Edge address, as an encoded value. Every redirect hop is checked against that store's hosts, protocol and port. There are no CORS headers, and cross-site requests are refused.

### TM-011: Bot check skipped, or a pass stolen or replayed

- **STRIDE:** Spoofing
- **STRIDE+:** Cloud/IAM & Edge
- **Trust Boundary:** TB-3: Internet to Worker API
- **Likelihood:** medium
- **Impact:** medium
- **Status:** mitigated
- **Attacker Control & Prerequisites:** Any caller controls the token and the pass header.
- **Attack Chain:** A reusable pass would undo the bot check.
- **Evidence:** `worker/gate.ts` (solvedChallenge, issuePass, checkPass), `tests/gate.test.ts`
- **Mitigation:** The token must succeed with the right action and hostname, and any error is a refusal. Passes are HMAC-signed, last 15 minutes, and only work from the same network and hostname. They are held in memory, never in a cookie.

### TM-012: Flood uses up the account's Worker allowance or locks others out

- **STRIDE:** Denial of Service
- **STRIDE+:** Cloud/IAM & Edge
- **Trust Boundary:** TB-3: Internet to Worker API
- **Likelihood:** medium
- **Impact:** medium
- **Status:** open
- **Attacker Control & Prerequisites:** Any caller. No bot check is needed to make the Worker run and answer 401 or 429.
- **Attack Chain:** Other Workers on the same Cloudflare account share a daily request limit on the free plan.
- **Evidence:** `cloudflare.config.ts` (PASSES, LOOKUPS, AREA, EVERYONE), `worker/index.ts` (handle)
- **Mitigation:** Limits per network, per neighbouring block and per Cloudflare location protect the stores and cap downloads. They run inside the Worker, so refused requests still count. Add a Cloudflare WAF rate limiting rule for /api/* on the custom domain, which stops them earlier. UNCLEAR: which Workers plan the production account uses.

### TM-013: Public Turnstile test keys used on a real site

- **STRIDE:** Spoofing
- **STRIDE+:** Cloud/IAM & Edge
- **Trust Boundary:** TB-3: Internet to Worker API
- **Likelihood:** low
- **Impact:** medium
- **Status:** mitigated
- **Attacker Control & Prerequisites:** A mistake when deploying, such as an unknown build mode.
- **Attack Chain:** Standalone
- **Evidence:** `cloudflare.config.ts`, `worker/gate.ts` (TEST_SECRET, solvedChallenge), `tests/gate.test.ts`
- **Mitigation:** The Worker refuses the test secret on any hostname other than localhost, so a wrong deploy fails closed.

### TM-014: Secrets leak through the repository, logs or errors

- **STRIDE:** Information Disclosure
- **STRIDE+:** Cloud/IAM & Edge
- **Trust Boundary:** TB-5: Source and CI to production
- **Likelihood:** low
- **Impact:** medium
- **Status:** mitigated
- **Attacker Control & Prerequisites:** Read access to the public repository or to responses.
- **Attack Chain:** The Turnstile secret also signs passes.
- **Evidence:** `cloudflare.config.ts`, `.gitignore`, `worker/index.ts` (problem)
- **Mitigation:** Keys are stored as Worker secrets, and copied there from a vault without being shown. Sitekeys are public by design. Errors are fixed sentences. GitHub secret scanning and push protection are on. Rotating the secret also ends every pass.

### TM-015: Malicious dependency or change reaches production

- **STRIDE:** Tampering
- **STRIDE+:** Supply Chain & CI/CD
- **Trust Boundary:** TB-5: Source and CI to production
- **Likelihood:** low
- **Impact:** critical
- **Status:** open
- **Attacker Control & Prerequisites:** A compromised npm package, GitHub account or merged pull request.
- **Attack Chain:** Bad build, then a deploy from a developer's machine.
- **Evidence:** `.github/workflows/ci.yml`, `pnpm-lock.yaml`, `.github/dependabot.yml`
- **Mitigation:** Actions are pinned to commits, workflow tokens are read-only, CI has no secrets, installs use the lockfile, and updates wait seven days. Still open: the main branch has no protection rules, and deploys are run by hand without a check that CI passed.

### TM-016: Vulnerable library data is stale or poisoned

- **STRIDE:** Tampering
- **STRIDE+:** Supply Chain & CI/CD
- **Trust Boundary:** TB-5: Source and CI to production
- **Likelihood:** medium
- **Impact:** low
- **Status:** accepted
- **Attacker Control & Prerequisites:** Whoever can change the RetireJS repository, or simply the passage of time.
- **Attack Chain:** Standalone
- **Evidence:** `scripts/update-retire.ts`, `src/engine/libraries.ts` (findLibraries)
- **Mitigation:** Accepted. The data is a reviewed copy in the repository, refreshed by hand, and each report shows its date. A slow pattern would be stopped by the time limit.

### TM-017: No record of who looked up what

- **STRIDE:** Repudiation
- **STRIDE+:** None
- **Trust Boundary:** TB-3: Internet to Worker API
- **Likelihood:** medium
- **Impact:** low
- **Status:** accepted
- **Attacker Control & Prerequisites:** Any caller.
- **Attack Chain:** Harder to investigate abuse after the fact.
- **Evidence:** `cloudflare.config.ts` (observability)
- **Mitigation:** Accepted as the price of the privacy promise. Request logging is off. Cloudflare's totals by status code are still available. There are no accounts or stored data to dispute.

### TM-018: Exports attack the program that opens them

- **STRIDE:** Tampering
- **STRIDE+:** None
- **Trust Boundary:** TB-2: Analysis result to page
- **Likelihood:** medium
- **Impact:** medium
- **Status:** mitigated
- **Attacker Control & Prerequisites:** The attacker controls names and other text in a package.
- **Attack Chain:** Opening a CSV in a spreadsheet runs a formula.
- **Evidence:** `src/engine/export.ts` (cell, md, toPolicy), `tests/tools.test.ts`
- **Mitigation:** CSV cells can't start a formula or a new column. Markdown is escaped. Policy files only accept real 32-letter IDs, so an ID of * can't block everything.

### TM-019: Behaviour that only appears at run time

- **STRIDE:** Tampering
- **STRIDE+:** None
- **Trust Boundary:** TB-1: Package to analysis worker
- **Likelihood:** high
- **Impact:** high
- **Status:** accepted
- **Attacker Control & Prerequisites:** The attacker decides behaviour on a server, builds strings while running, or uses WebAssembly.
- **Attack Chain:** Standalone
- **Evidence:** `src/app/Home.tsx` (Home), `README.md`, `src/engine/rules.ts` (CODE_RULES)
- **Mitigation:** Accepted as a limit of reading code without running it. The page and README say so, no result is ever called safe, and the access score shows what a hidden payload could reach.

### TM-020: Daily results are tampered with or wrong

- **STRIDE:** Tampering
- **STRIDE+:** Supply Chain & CI/CD
- **Trust Boundary:** TB-5: Source and CI to production
- **Likelihood:** low
- **Impact:** high
- **Status:** mitigated
- **Attacker Control & Prerequisites:** Someone who can write to the popular-data branch, or a package that attacks the scanner while it runs.
- **Attack Chain:** A false clean result, shown on the home page to everyone.
- **Evidence:** `.github/workflows/daily-check.yml`, `scripts/popular/check.ts` (scan), `scripts/popular/scan-one.ts`, `src/engine/popular.ts` (readIndex)
- **Mitigation:** Packages are read in a job with read-only access, each in its own process with a time limit and no inherited secrets. A second job that runs no project code publishes the files. Only packages signed by the store for the right ID are used, a run with many failures publishes nothing, and the page checks the shape of what it receives and offers a fresh analysis.

### TM-021: Innocent extension is labelled as an attack

- **STRIDE:** Tampering
- **STRIDE+:** None
- **Trust Boundary:** TB-5: Source and CI to production
- **Likelihood:** low
- **Impact:** high
- **Status:** mitigated
- **Attacker Control & Prerequisites:** A mistake in the attack library, or a report that names bystanders.
- **Attack Chain:** Harm to an honest developer, and lost trust in real warnings.
- **Evidence:** `src/data/attacks.ts` (ATTACKS), `src/engine/known.ts` (knownFindings), `tests/attacks.test.ts`
- **Mitigation:** Every identifier was checked against its linked report, and innocent extensions named in those reports are tested to be absent. Hijacked products match only on the bad versions. Later versions get a note, not a warning. The home page says that a high level means more to review, not wrongdoing.

### TM-022: Past scans are read by someone else on the same computer

- **STRIDE:** Information Disclosure
- **STRIDE+:** None
- **Trust Boundary:** TB-2: Analysis result to page
- **Likelihood:** low
- **Impact:** low
- **Status:** mitigated
- **Attacker Control & Prerequisites:** Someone using the same browser profile.
- **Attack Chain:** Standalone
- **Evidence:** `src/app/history.ts` (rememberScan, forgetScans), `src/app/Recent.tsx` (Recent)
- **Mitigation:** The home page says that recent scans are kept in this browser, and one button clears them. At most 30 reports are kept, never the packages. Use a private window for packages you don't want remembered.

### TM-023: Extension talks the AI reviewer into a clean verdict

- **STRIDE:** Tampering
- **STRIDE+:** AI/LLM & Agentic
- **Trust Boundary:** TB-6: Worker to AI and intelligence services
- **Likelihood:** high
- **Impact:** high
- **Status:** mitigated
- **Attacker Control & Prerequisites:** The extension's author controls every character the model reads.
- **Attack Chain:** A planted clean verdict lends trust to a hostile extension.
- **Evidence:** `worker/review.ts` (INSTRUCTIONS, buildPrompt, checkAnswer), `scripts/judge.ts`, `tests/opinion.test.ts`
- **Mitigation:** Package text sits between random markers and is declared untrusted. The model has no tools and can only fill in a fixed form. Attempts to steer it are reported to the reader. The review never changes the scores, which come from fixed rules, and a test case with a planted instruction is part of pnpm judge. A new kind of persuasion could still work.

### TM-024: False verdict planted for someone else's extension

- **STRIDE:** Spoofing
- **STRIDE+:** AI/LLM & Agentic
- **Trust Boundary:** TB-3: Internet to Worker API
- **Likelihood:** medium
- **Impact:** high
- **Status:** mitigated
- **Attacker Control & Prerequisites:** Any visitor, if the server took code or results from them.
- **Attack Chain:** A saved verdict is shown to everyone.
- **Evidence:** `worker/remote.ts` (openRemote), `worker/handle.ts` (reviewScanned), `worker/objects.ts` (Review)
- **Mitigation:** The server fetches the package from the store over HTTPS and accepts nothing from the visitor except an ID. Edge is left out because its downloads are not encrypted.

### TM-025: AI wrongly accuses an honest extension

- **STRIDE:** Tampering
- **STRIDE+:** AI/LLM & Agentic
- **Trust Boundary:** TB-6: Worker to AI and intelligence services
- **Likelihood:** medium
- **Impact:** high
- **Status:** mitigated
- **Attacker Control & Prerequisites:** No attacker needed. Models make mistakes.
- **Attack Chain:** Harm to a developer, repeated to every visitor.
- **Evidence:** `worker/review.ts` (checkAnswer), `src/app/Opinions.tsx` (AiOpinion)
- **Mitigation:** Each concern must quote code that is really in the package, and an accusation with no surviving evidence is withdrawn. The page names the model, the date and how much was read, and says it can be wrong. There is no appeal process yet beyond opening an issue.

### TM-026: Visitors run up the AI bill or use up lookup quotas

- **STRIDE:** Denial of Service
- **STRIDE+:** AI/LLM & Agentic
- **Trust Boundary:** TB-3: Internet to Worker API
- **Likelihood:** high
- **Impact:** medium
- **Status:** mitigated
- **Attacker Control & Prerequisites:** Anyone who passes the bot check.
- **Attack Chain:** The day's budget is gone, so reviews pause for everyone.
- **Evidence:** `worker/objects.ts` (Ledger), `worker/budget.ts`, `tests/opinion.test.ts`
- **Mitigation:** One ledger sets aside the worst-case cost before each call, so the daily limit holds under any load. Nobody can ask for a review directly. One starts only when the server fetches a Chrome package for a scan, is reused per version, and is limited per visitor. Using up the budget remains possible, and only pauses this one feature.

### TM-027: Address checks reveal what someone is looking into

- **STRIDE:** Information Disclosure
- **STRIDE+:** None
- **Trust Boundary:** TB-6: Worker to AI and intelligence services
- **Likelihood:** medium
- **Impact:** low
- **Status:** accepted
- **Attacker Control & Prerequisites:** The lookup services see the addresses, though not who asked.
- **Attack Chain:** Standalone
- **Evidence:** `worker/intel.ts` (checkAddresses), `src/app/Opinions.tsx` (AddressOpinion)
- **Mitigation:** Accepted. Nothing is sent until the button is pressed, the text beside it says what is sent, private addresses are refused, and requests come from the server, not the visitor.

### TM-028: Copy of a well-known extension is picked from the search results

- **STRIDE:** Spoofing
- **STRIDE+:** None
- **Trust Boundary:** TB-4: Worker to extension stores
- **Likelihood:** high
- **Impact:** medium
- **Status:** mitigated
- **Attacker Control & Prerequisites:** Anyone can publish an extension under a popular name, with any icon and text.
- **Attack Chain:** The wrong extension is audited, and its result is trusted for the real one, or the other way round.
- **Evidence:** `worker/names.ts` (Names), `src/app/Matches.tsx` (Matches), `tests/search.test.ts`
- **Mitigation:** Matches are ordered by how closely they fit and by the store's user count, which is far harder to fake than a name. The publisher, users, rating and ID sit beside each one, and the page says that names are copied. Icons are left out because they are copied too. A copy with bought users could still rank well.

### TM-029: Searches flood a store, or fill the list of names with junk

- **STRIDE:** Denial of Service
- **STRIDE+:** Cloud/IAM & Edge
- **Trust Boundary:** TB-4: Worker to extension stores
- **Likelihood:** medium
- **Impact:** medium
- **Status:** mitigated
- **Attacker Control & Prerequisites:** Anyone who passes the bot check. One search can read up to 12 listing pages.
- **Attack Chain:** The store blocks the Worker, which would stop lookups for everyone.
- **Evidence:** `worker/catalogue.ts` (PAGES_A_MINUTE, find), `worker/budget.ts` (SEARCHES_EACH), `worker/handle.ts` (refuse), `tests/search.test.ts`
- **Mitigation:** Searches need a pass and count towards the same limits as other lookups. One visitor can make 300 Chrome searches a day. All searches together read at most 120 pages a minute, and a page is not read again for 30 days. Only Google's sitemap and listing pages can add names, never a visitor. Search text is split into plain words and bound as a value, so it can't change the query.

### TM-030: Search text shows what someone is looking into

- **STRIDE:** Information Disclosure
- **STRIDE+:** None
- **Trust Boundary:** TB-3: Internet to Worker API
- **Likelihood:** medium
- **Impact:** low
- **Status:** accepted
- **Attacker Control & Prerequisites:** Cloudflare and Microsoft handle the text, though Microsoft is not told who asked.
- **Attack Chain:** Standalone
- **Evidence:** `worker/search.ts` (searchEdge), `src/app/search.ts` (searchFirefox), `cloudflare.config.ts` (observability)
- **Mitigation:** Accepted. Nothing is sent until the visitor presses Search, the text beside the box says where it goes, and the Worker neither stores nor logs it. Firefox searches go straight to Mozilla.

## Assumptions & Out of Scope

- **Assumptions:**
  - Chrome and Edge keep the private keys behind their store signatures safe.
  - The browser enforces content security policy and WebCrypto correctly.
  - Cloudflare sets `CF-Connecting-IP` itself, and ignores a value sent by the visitor.
- **Out of Scope:**
  - The security of extensions that Fossick reports on.
  - The visitor's own computer and browser extensions.
- **Open Verification Items (`UNCLEAR`):**
  - Which Workers plan the production Cloudflare account uses, and whether the zone has a WAF rate limiting rule (TM-012).
  - How closely Cloudflare's rate limits are enforced across locations (TM-012).

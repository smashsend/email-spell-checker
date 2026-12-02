# Security report: `@zootools/email-spell-checker` 1.13.0

- **Date:** 2026-11-13
- **Scope:** `src/` at HEAD `51ec86a`, the published 1.13.0 tarball, the demos and README, dependencies and lockfiles, and the release process.
- **Inputs:** six audit reports in this folder, written independently. The second opinion was written without reading the others:

| Report | Focus |
|---|---|
| [`regex-redos.md`](./regex-redos.md) | Regex injection and ReDoS |
| [`fuzz-input.md`](./fuzz-input.md) | Fuzzing and hostile input |
| [`xss-prompt-injection.md`](./xss-prompt-injection.md) | XSS, demos, prompt injection |
| [`supply-chain-deps.md`](./supply-chain-deps.md) | Dependencies and install-time attacks |
| [`release-integrity.md`](./release-integrity.md) | Release pipeline and integrity of the published 1.13.0 |
| [`second-opinion.md`](./second-opinion.md) | Blind review of `src/` |

- **Method for this report:** I re-ran the PoC for every Medium-or-higher finding myself (output in [§7](#7-re-verification-output)). I merged duplicates across the reports and re-rated a few findings where the reports disagreed. This was an audit only. Nothing under `src/`, `dist/`, `demos/`, `package.json` or the lockfiles was changed.

---

## 1. Executive summary: is it "all good"?

**The code is in good shape. The release process is not.**

- **The library code has no serious vulnerability.** 1.13.0 has no regex injection and no ReDoS. Hostile input does not make it crash or hang, and it does not cause prototype pollution or XSS. It makes no network calls, uses no `eval`, and has zero runtime dependencies. The worst code issue is **Medium (SO-01)**. When the input domain has a short subdomain label, the fallback can "correct" a valid address to a *different, unlisted* domain, for example `a@corp.b.net` → `a@corp.net`. This only causes harm if the app auto-applies the suggestion, or if the user accepts it without reading. Everything else in `src/` is Low or Info.
- **The published 1.13.0 is clean.** I rebuilt the `v1.13.0` tag from source, and its output is byte-identical to the `dist/` on npm. The tarball has no install hooks and no runtime dependencies.
- **The real risk is someone publishing a malicious version (High, SC-01).**
  - A long-lived npm publish token sits in `~/.npmrc` on the maintainer's laptop. About 930 third-party dev packages run on that same machine on every install, test and commit.
  - Publishing is done by hand from the laptop. There is no provenance and only one maintainer.
  - This is exactly how the 2025 Shai-Hulud worm spread. A single compromised dev dependency, or a phishing hit, would let an attacker ship malware to about 176k weekly installs. Consumers would have no way to tell it from a real release.
- **Older versions (≤ 1.12.0) do have a real regex-injection and DoS bug (RR-02, High).** It was fixed in 1.13.0. 1.12.0 was "latest" for almost 4 years, so most users are probably still on it. Publishing a security advisory is worth doing so `npm audit` tells them to upgrade.

**Top three actions:**
1. Remove the local npm token and move publishing to GitHub Actions with Trusted Publishing (provenance).
2. Add a project `.npmrc` with a 7-day `min-release-age` and `ignore-scripts=true`.
3. Publish a GitHub Security Advisory for `< 1.13.0`.

The code fixes (§6, Q1–Q6) are each a few lines.

---

## 2. Direct answers

### Do we have regex injection?

**Not in 1.13.0. Yes in 1.12.0 and earlier.**

- **1.13.0:** `src/` contains no `new RegExp`/`RegExp()` at all. The 9 regex literals are fixed patterns. They were checked with `recheck`, and all 9 are safe or linear. No option and no part of the email is ever compiled into a pattern.
- **The TLD swap** used to be `new RegExp(tld + '$')`. It is now plain `slice` (`src/lib/suggest-email.ts:114-118`).
- **A 320-character input cap** runs before any other work (`suggest-email.ts:15`).
- **≤ 1.12.0 (RR-02, High, re-verified on the real published 1.12.0 tarball):**
  - `run({email:'u@x.co)'})` **throws** `Invalid regular expression: /co)$/: Unmatched ')'`.
  - A 3,000-character crafted input (`'u@' + 'a'.repeat(3000) + '!.a*a*'`) blocks the event loop for **5.0 s**. On a Node server, that one request stalls the whole process.
- **One leftover nit (RR-01, Low):** the SLD swap uses `String.prototype.replace` with a *string replacement*. As a result, `$&`, `` $` `` and `$'` in a **developer-supplied** `secondLevelDomains` entry get expanded. This is not regex injection, and end users cannot reach it, because the pattern side is a literal string. It is a one-line fix.

### Do we have prompt injection?

**No.** The library contains no AI, LLM, network, `eval` or dynamic-code paths. It is pure string math, and nothing in it treats text as instructions.

The only angle is downstream: the local part of a suggestion is attacker-chosen text, up to 320 characters, with no newlines and no `<>"`. If an app pastes emails into an LLM prompt, it should treat them as data. That risk is the same with or without this library, since the app already holds the raw email (XP-4, Info).

### Could we be hit by an npm supply-chain attack like chalk/debug or Shai-Hulud, and what stops it?

There are two directions, and they have very different answers.

| Direction | Exposed? | What stops it today |
|---|---|---|
| **A compromised dependency reaches our consumers through us** (how chalk/debug spread) | **No.** | The published package has **0 runtime dependencies** and no `pre/post/install` hooks. Nothing transitive can be swapped under consumers. |
| **Known-bad 2025 versions in our tree** (chalk 5.6.1, debug 4.4.2, @ctrl/tinycolor 4.1.1/2, eslint-config-prettier 10.1.6/7, and others) | **No.** | Re-verified: no match in the root lockfile or any of the 4 demo lockfiles. The supply-chain audit also checked git history, the OSV `MAL-*` database (0 hits across 1,244 pairs) and a Shai-Hulud IOC file sweep. All were clean. |
| **Our own package gets hijacked and republished** (how Shai-Hulud spread: it steals `~/.npmrc` tokens and republishes everything the token can publish) | **Yes. This is the main risk (SC-01, High).** | **Almost nothing.** The token is long-lived and stored on disk. About 930 dev packages run with access to it. 18 of 22 dev deps use `^` ranges, and there is no release-age cooldown. There is no CI, no provenance and only one maintainer. Registry signatures exist, but a hijacked publish is validly signed too. The only gate is npm-account 2FA, whose setting I could not verify. |

What *would* stop it is in the plan at S1–S4: Trusted Publishing with provenance and "disallow tokens", a `min-release-age=7` cooldown (a 7-day cooldown would have blocked every 2025 incident), `ignore-scripts=true`, an `npm ci`-based release, and a second maintainer.

---

## 3. Findings, deduplicated and sorted by severity

"Re-verified" means I re-ran the PoC for this report. Low and Info findings were not re-run individually; they are covered by the passing `test/security` specs.

| # | ID (merged from) | Title | Severity | Where | Re-verified |
|---|---|---|---|---|---|
| 1 | **SC-01** (= RI-1) | Long-lived npm publish token on a machine running ~930 dev packages; local publish; no provenance | **High** (process) | `~/.npmrc`, `package.json` `release` | ✅ token line present (value not printed), 1 maintainer, no `dist.attestations` |
| 2 | **RR-02** | Regex injection and polynomial ReDoS in TLD replacement, **≤ 1.12.0 only** (fixed in 1.13.0) | **High** for users on old versions; none in 1.13.0 | 1.12.0 `dist/lib/suggest-email.js:70` | ✅ throws on `)`; 5.0 s at n=3000; 1.13.0 takes 0.003 ms |
| 3 | **SO-01** (+ FZ-03, FZ-08) | The fallback builds unlisted domains and can delete subdomain labels | **Medium** | `src/lib/helpers/parse-email.ts:36-40`, `src/lib/suggest-email.ts:90-128` | ✅ e.g. `a@corp.b.net`→`corp.net`, `a@me.gov.uk`→`me.gov`, `a@foo.co.com`→`foo.co` |
| 4 | **SC-02** | `release` runs tests, then `npm install`, then build and publish of the local working tree | **Medium** | `package.json` `scripts.release` | ✅ script confirmed |
| 5 | **SC-03** | 18 of 22 dev deps use `^`; no `min-release-age`; no Dependabot/Renovate; override targets also use `^` | **Medium** | `package.json` devDependencies, `overrides` | ✅ 18/22 `^`; no `.npmrc` or bot config; npm 11.20 supports `min-release-age` (currently `null`) |
| 6 | **RI-2** | One maintainer; no CI, `SECURITY.md` or `CODEOWNERS`; unsigned commits | **Medium** | repo root, `.github/` | ✅ none present (`.github/` has only issue/PR templates) |
| 7 | SO-02 = FZ-04 | `0` thresholds are silently replaced by the defaults (`\|\|`) | Low | `src/lib/helpers/get-options.ts:14-19` | ✅ `gmal.com` with all thresholds 0 → `gmail.com` |
| 8 | RR-01 = FZ-06 | `$&`, `` $` ``, `$'` expanded in custom `secondLevelDomains` | Low | `src/lib/suggest-email.ts:99-102` | ✅ `hotmailhotmail.xyz`, `hotmail.xyz.xyz` |
| 9 | XP-1 + FZ-01 | Output is `encodeURI`'d, not HTML/attribute/mailto/shell-safe (`' & \` ( ) ; = space ? %` pass through); README says nothing | Low (docs) | `src/lib/helpers/encode-email.ts`, README | spec |
| 10 | XP-2 + RI-3 | README/demo CDN import is unpinned (`/+esm` = latest); no SRI on demo CDN links | Low | `README.md:94,100`, `demos/*/index.html` | ✅ README:94 |
| 11 | FZ-02 = XP-3 | Local part is lowercased and percent-encoded (`josé@` → `jos%C3%A9@`) | Low (correctness) | `src/lib/suggest-email.ts:19` | spec (`test.failing`) |
| 12 | SC-04 | Unused semantic-release stack and unmaintained commitizen fork double the dev tree; cause 35 of 41 audit findings | Low | `package.json` | — |
| 13 | SC-05 | Husky hooks call `npx`, which can fetch an unrelated `cz` package from the registry | Low | `.husky/pre-commit`, `.husky/prepare-commit-msg` | — |
| 14 | SC-06 | 41 dev-only `npm audit` findings (0 high or critical, **0 with `--omit=dev`**) | Low | lockfile | ✅ `--omit=dev`: 0 |
| 15 | FZ-05 | `run(null)` throws a raw `TypeError` (`getOptions` runs before validation) | Info | `src/lib/run.ts:7-8` | spec |
| 16 | FZ-07 | Exceptions from callbacks and `distanceFunction` propagate | Info | `src/lib/run.ts:11-16` | spec |
| 17 | XP-4 | Downstream LLM pipelines: the local part is attacker free text | Info | — | — |
| 18 | RR-03/04/05 | Worst-case timings at the cap, deep-imported helpers, huge custom lists: all linear | Info (no issue) | — | — |
| 19 | SC-07/08/09, RI-4/5, XP-5 | Inert `@parcel/watcher` install hook; 32 sha1-only lock entries; demos on `^1.8.3`; `.env` already untracked; `prepare: husky`; demo port comment | Info | — | `@parcel/watcher` is the only hook ✅ |

### Where the reports disagreed, and my call

- **SO-01 (second opinion: Medium) vs FZ-03 (Low) and FZ-08 (Info).** The fuzz audit saw parts of this problem but rated it as a cosmetic oddity. The blind review identified the actual risk: the suggested domain is a *different recipient* outside the configured list. I re-ran it on a small corpus of realistic subdomain addresses (§7.2). Long labels such as `cs.stanford.edu`, `mail.acme.com` and `dept.ox.ac.uk` are left alone. Short second labels are not: `corp.b.net`→`corp.net`, `hr.k.co`→`hr.co`, `foo.co.com`→`foo.co`, `me.gov.uk`→`me.gov`, `team.a.io`→`team.at`. **I keep it at Medium.** An attacker can pre-register the likely outputs. Any app that auto-applies suggestions would then send verification or reset mail to the attacker. In confirm-first UIs like the demos, the effective risk is Low. I agree with the fuzz audit on one point: there is **no IDN homograph issue** (`gmаil.com` with a Cyrillic а → no suggestion).
- **SC-01 (supply-chain: High) vs RI-1 (release-integrity: Medium).** These describe the same token and publish-from-laptop risk. **I rate it High.** The precondition, a compromised dev dependency, actually happened three times in 2025 to packages this repo uses (eslint-config-prettier, chalk/debug, and the Shai-Hulud worm). The blast radius is every downstream app. It is not Critical, because it still needs that first compromise or a successful phish.
- **RR-02** applies only to old versions. I list it as High so that it drives the advisory. It needs no code change.
- No Medium-or-higher finding failed to reproduce, so nothing was dropped.

---

## 4. What's already good

- **Zero runtime dependencies and no install hooks** in the published package, so dependency hijacks cannot reach consumers through it.
- **The published 1.13.0 matches source:** its `dist/` is byte-identical to a clean `tsc` build of tag `v1.13.0`, and `gitHead` equals the tag commit. The tarball has 29 files, all `dist/` plus README, LICENSE and package.json. It contains no network, `eval`, `process` or `child_process` code.
- The **`files: ["dist/**/*"]` allowlist** means `.env`, tests, demos and `src` can never ship.
- **#45 hardening works:** the 320-character cap is checked first, malformed UTF-16 returns `undefined` instead of throwing, and the regex-built TLD swap is gone. All paths are linear, at under 0.1 ms per call at the cap.
- **Safe output encoding:** suggestions can never contain raw CR/LF, NUL, `<`, `>`, `"` or `\`. That rules out header splitting and element injection directly from the output.
- **No prototype pollution:** all lookups use `indexOf` or `===`, and nothing writes to object keys.
- **Demos are XSS-free:** the HTML demo uses `innerText`, React and Vue auto-escape, and Express returns JSON only.
- **Clean lockfiles:**
  - No known-malicious versions, now or in git history.
  - All packages resolve from the registry, with integrity hashes everywhere.
  - No drift between `package.json`, the lockfile and `node_modules`.
  - All 933 installed packages have valid registry signatures.
- **`npm audit --omit=dev`** reports 0 for the library and all 4 demos.
- **`.env` is already untracked** (#48). It only ever held `TS_NODE_*` debug flags, never secrets.
- **The audit itself left a safety net:** `test/security/*` (3 suites) pins every open bug as `test.failing`, and the inventory test `RR-INV` fails the build if a new regex or pattern API appears in `src/`.

---

## 5. Things I could not verify

- npm account 2FA mode, the token's type, scope and expiry, and the package's "disallow tokens" setting. All need a login, which this audit does not do.
- GitHub branch protection, tag rules and org 2FA (UI only).
- Whether the maintainer's machine itself is clean, and whether a bad 2025 version was ever installed globally or via `npx` in another project. If in doubt, rotate the token.

---

## 6. Fix plan, prioritized (quick wins first)

Semver is judged against the public `run()` contract. "None" means a repo or process change with no published-code change.

### Phase 1: quick wins (under an hour each)

| # | Fixes | Proposed change | Test | Semver |
|---|---|---|---|---|
| **S1** | SC-01 (part) | **Today:** revoke the token in `~/.npmrc` and remove the line. For any manual release until S4 is done, run `npm login` with 2FA, publish, then `npm logout`. Check that account 2FA uses a security key or passkey. | `grep -c _authToken ~/.npmrc` → 0 | none |
| **S2** | SC-03, SC-07 | Add a root `.npmrc`: `min-release-age=7`, `ignore-scripts=true`, `allow-git=none`, `save-exact=true`. Add `"engines": {"npm": ">=11.10"}` or a README note. Contributors run `npm run prepare` once for husky. | `npm config get min-release-age` → `7`; `npm ci` in a fresh clone still passes tests | none (`engines.npm` affects contributors only, because `engines` is not enforced for consumers by default) |
| **S3** | SC-02 | `"release": "git diff --quiet HEAD && npm ci && npm run typecheck && npm test && npm run build && npm publish"` (install, then test, then build, from a clean tree). | Dirty tree → release aborts | none |
| **A1** | RR-02 | Publish a GitHub Security Advisory (request a CVE) for `< 1.13.0`: "regex injection / ReDoS in TLD suggestion". Optionally `npm deprecate '@zootools/email-spell-checker@<1.13.0' 'ReDoS fixed in 1.13.0'`. | `npm audit` in a project on 1.12.0 flags it | none (metadata) |
| **Q1** | RR-01 / FZ-06 | `suggest-email.ts:99-102` → `closestDomain = closestSecondLevelDomain + closestDomain.slice(email.secondLevelDomain.length);` | Change the 3 `test.failing` RR-01 cases and FZ-06 to `test` | **patch** |
| **Q2** | SO-02 / FZ-04 | `get-options.ts:14-19`: replace `\|\|` with `??` for the 3 thresholds. Validate them as finite numbers ≥ 0 in `assert-valid-user-options.ts`. | Change FZ-04 to `test`. Add: with thresholds all `0`, `gmal.com` → `undefined` and `gmail.com` → `undefined` | **patch** (bug fix; release note: "`0` now means exact match only") |
| **Q3** | FZ-05 | `run.ts`: validate `userOptions` (non-null object) *before* `getOptions`. | `run(null)` throws `Error('…options…')`; change FZ-05 to `test` | **patch** |
| **D1** | XP-1, FZ-01, FZ-07, XP-2, RI-3 | README: add the "Security notes for consumers" block drafted in `xss-prompt-injection.md` §4 (render as text, encode per sink, confirm before saving, callback exceptions propagate). Pin the CDN snippet to an exact version (`@1.13.0/+esm`). Add `integrity`/`crossorigin` to the demo Font Awesome links. | Docs review | none |
| **D2** | RI-2 | Add `SECURITY.md` (supported versions; report via GitHub private vulnerability reporting). Enable private reporting, Dependabot alerts, secret scanning and push protection (UI). | File exists; GitHub "Security" tab shows a policy | none |
| **D3** | SC-05 | Husky: `npx --no-install lint-staged` and `npx --no-install cz --hook`. | Remove `node_modules/.bin/cz` → commit no longer offers to download `cz` | none |

### Phase 2: release pipeline (half a day, closes the High)

| # | Fixes | Proposed change | Test | Semver |
|---|---|---|---|---|
| **S4** | SC-01, RI-1, RI-2 | Add `.github/workflows/release.yml`: tag- or `main`-triggered, `id-token: write`, actions pinned by SHA, `npm ci --ignore-scripts`, test, build, `npm audit signatures`, then `npm publish` (or semantic-release). Gate it with a GitHub Environment that has required reviewers. Configure an npm **Trusted Publisher** for that workflow. Then set the package to **"Require 2FA and disallow tokens"**. A sample workflow is in `release-integrity.md` §5. | After the first CI release, `npm view @zootools/email-spell-checker dist.attestations` is non-empty and npmjs.com shows the provenance badge | none (next release ships with provenance) |
| **S5** | RI-2 | Add a second npm maintainer with 2FA. Protect `main` (PR plus review, no force push). Add a `v*` tag ruleset and `CODEOWNERS` for `.github/` and `package.json`. | UI checks | none |
| **S6** | SC-03 | Pin the 18 `^` dev deps exactly (`typescript` first, since its output *is* `dist/`). Pin the `overrides` targets (`"14.0.6"`, `"11.0.8"`). Add Dependabot with `cooldown: default-days: 7`. | `npm ci` passes; Dependabot PRs appear weekly | none |
| **S7** | SC-04, SC-06 | Pick **one** release mechanism and delete the other. Dropping semantic-release and the `@ryansonshine/*` commitizen fork cuts the lockfile by 54% and removes all 35 moderate audit findings. **Maintainer decision.** | `npm audit` → 6 low / 0 moderate | none |
| **S8** | detection | PR workflow: `npm audit --omit=dev --audit-level=low`, `npm audit signatures`, OSV-Scanner. Optionally the Socket GitHub app. | Workflow is green on a PR | none |

### Phase 3: behaviour fixes that change suggestions (need a decision)

| # | Fixes | Proposed change | Test | Semver |
|---|---|---|---|---|
| **Q4** | SO-01 (subdomain deletion) | In the TLD swap (`suggest-email.ts:106-120`), only accept a candidate TLD with the **same number of labels** as the parsed `topLevelDomain`. This stops `b.net`→`net` (2 labels → 1) but keeps `co.uj`→`co.uk` and `con`→`com`. | New cases: `a@corp.b.net`, `a@hr.k.co`, `a@foo.co.com`, `a@me.gov.uk` keep all their labels (no suggestion drops a label); existing suite still green | **patch** (fewer wrong suggestions; existing tests must pass) |
| **Q5** | FZ-03, FZ-08 | Return `undefined` if the parsed domain has an empty label (`gmail..con`) or any character outside `[a-z0-9.-]` after encoding (e.g. `%E2%80%AE…`). | Change FZ-03 to `test`; add `a@gmail..con` → `undefined` | **patch** |
| **Q6** | SO-01 (unlisted provider × TLD combos such as `hotmail.finance`) | Add an opt-in `strict: true` option: only return suggestions whose domain is in `domains`. Document the recipient-ownership risk of the SLD×TLD fallback in the README. Making strict the default would be a **major**. | `strict:true`: `u@hotmial.finance` → `undefined`, `u@gmial.com` → `gmail.com` | **minor** (opt-in) / **major** (if default) |
| **Q7** | FZ-02 / XP-3 | Build `address` from the original input's local part (keep case and non-ASCII letters). **Still** percent-encode controls, U+2028/2029 and `< > " \`, so the output stays CR/LF- and tag-free. | Change FZ-02 to `test`; the XSS spec's "no `<>\"` or CR/LF" tests stay green | **minor** (visible output change for non-ASCII or uppercase local parts) |

**Suggested release grouping:**
- **1.13.1:** Q1–Q5 plus D1, as the first release through S4, so it carries provenance.
- **1.14.0:** Q6 and Q7.
- If you later make `strict` the default, release it as 2.0.0.

---

## 7. Re-verification output

All commands were run on 2026-11-13 with Node v26.13.0 and npm 11.20.0. Scratch files are in `/private/tmp/claude-501/-Users-ferreiro-Documents-Github-email-spell-checker/ca6e6768-99e3-4ea8-bb42-11362fd5c92b/scratchpad/poc/`. The PoC scripts import `src/` directly via `ts-node --transpile-only`.

### 7.1 Test suite (`npm test`, includes all `test/security` specs)

```text
Test Suites: 4 passed, 4 total
Tests:       113 passed, 113 total
```

The suites are `test/index.spec.ts`, `test/security/regex-redos.spec.ts`, `test/security/fuzz-input.spec.ts` and `test/security/xss-prompt-injection.spec.ts`. Open bugs are encoded as `test.failing`, so the suite is green while they exist. It ran with no errors from other in-progress sub-threads.

### 7.2 `src/` findings (SO-01, SO-02, RR-01, RR-02 regression)

```text
--- SO-01 / FZ-03 / FZ-08: fallback output outside configured domains
SO-01 subdomain label dropped     "u@marigold.a.com"   -> u@marigold.com   [NOT in POPULAR_DOMAINS]
SO-01 corp subdomain              "jane@mail.acme.co.uk" -> undefined
SO-01 composed provider+tld       "u@hotmial.finance"  -> u@hotmail.finance [NOT in POPULAR_DOMAINS]
SO-01 restricted lists            "u@marigold.a.com" (domains:[], sld:[], tld:['com']) -> u@marigold.com
FZ-08 double dot                  "a@gmail..con"       -> a@gmail.co
FZ-03 cyrillic a (no lookalike)   "a@gmаil.com"        -> undefined
--- SO-02 / FZ-04: zero thresholds
zero thresholds                   "u@gmal.com"         -> u@gmail.com
--- RR-01 / FZ-06: $ patterns in custom SLD
RR-01 sld=hotmail$&               "u@hotmail.xyz"      -> u@hotmailhotmail.xyz
RR-01 sld=hotmail$'               "u@hotmail.xyz"      -> u@hotmail.xyz.xyz
RR-01 sld=hotmail$`               "u@hotmail.xyz"      -> u@hotmail.xyz   (input returned as a "suggestion")
--- RR-02 regression on current src
metachar TLD                      "u@x.co)"            -> u@x.com          (no throw)
3000-char a*a* payload ms: 0.002583
```

SO-01 severity probe on realistic subdomain addresses (default options):

```text
john@cs.stanford.edu   -> undefined        a@mx.x.com     -> a@mx.com
a@us.ibm.com           -> undefined        a@me.gov.uk    -> a@me.gov
a@mail.acme.com        -> undefined        a@team.a.io    -> a@team.at
a@eng.uber.com         -> undefined        a@corp.b.net   -> a@corp.net
a@student.uni.edu      -> undefined        a@foo.co.com   -> a@foo.co
a@dept.ox.ac.uk        -> undefined        a@x.io.com     -> a@x.io
                                           a@shop.e.org   -> a@shop.org
                                           a@hr.k.co      -> a@hr.co
```

### 7.3 RR-02 on the real published 1.12.0 (`npm pack @zootools/email-spell-checker@1.12.0` into scratch)

```text
u@x.co) -> THROWS Invalid regular expression: /co)$/: Unmatched ')'
n=300  ms= 30.9
n=1000 ms= 268.8
n=3000 ms= 5000.6
```

### 7.4 Published 1.13.0 integrity

```text
$ npm pack @zootools/email-spell-checker@1.13.0 ; git archive v1.13.0 src tsconfig*.json | tar x ; tsc -p tsconfig.build.json --outDir out
$ diff -r pub/package/dist tag/out
1.13.0 tarball dist == clean build of v1.13.0: IDENTICAL
git rev-parse v1.13.0                      -> ca0a5e4e0e0fc31444e1505e9dd24eead0f58d2f
npm view ...@1.13.0 gitHead                -> ca0a5e4e0e0fc31444e1505e9dd24eead0f58d2f
npm notice shasum: d3301172feab392846d5fda03b7c7b178eb597aa   total files: 29
grep http|eval|new Function|fetch|child_process|process. in dist/*.js -> only comment URLs
npm view ...@1.13.0 dependencies / scripts.{pre,,post}install -> (absent)
npm view ...@1.13.0 dist.attestations      -> (absent: no provenance); dist.signatures present
```

### 7.5 Supply chain and release (SC-01, SC-02, SC-03, RI-2)

```text
== SC-01/RI-1 token presence (value never printed)
~/.npmrc mode -rw-------, lines containing _authToken: 1, NPM_TOKEN/NODE_AUTH_TOKEN env vars: 0
maintainers: [ "ferreiro <…>" ]   (1 maintainer)
== SC-02 release script
"scripts.release": "npm run test && npm install && npm run build && npm publish"
"scripts.prepare": "husky"
== SC-03
22 devDeps, 18 on ^
overrides {"glob@>=9.0.0":"^14.0.6","minimatch@>=7.0.0":"^11.0.8"}
no .npmrc, no .github/dependabot.yml, no renovate.json
npm config: min-release-age = null, ignore-scripts = false, allow-git = "all"
== RI-2
no .github/workflows, no SECURITY.md, no CODEOWNERS
== consumer exposure
npm audit --omit=dev        -> found 0 vulnerabilities
dep install hooks in tree   -> node_modules/@parcel/watcher only
== 2025 compromised versions (chalk/debug/qix set, @ctrl/tinycolor, eslint-config-prettier, eslint-plugin-prettier, synckit, @pkgr/core, napi-postinstall)
package-lock.json                     compromised: NONE
demos/javascript/package-lock.json    compromised: NONE
demos/node-express/package-lock.json  compromised: NONE
demos/react/package-lock.json         compromised: NONE
demos/vue/package-lock.json           compromised: NONE
Shai-Hulud IOC files (setup_bun.js, bun_environment.js, truffleSecrets.json) in node_modules: none
```

I did not re-run the OSV `MAL-*` sweep or the lockfile git-history search. Those results come from `supply-chain-deps.md` §3.

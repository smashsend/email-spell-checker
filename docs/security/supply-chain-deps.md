# Supply chain audit: dependency and install-time attacks

- **Package:** `@zootools/email-spell-checker` v1.13.0
- **Audit date:** 2026-11-13
- **Scope:** runtime and dev dependencies, lockfiles (root and `demos/*`), install-time scripts, the release flow, and exposure to account-takeover and worm incidents like the 2025 chalk/debug hijack and Shai-Hulud.
- **Method:** read-only. No `npm install` ran in the repo or the demos, and nothing was published or logged into. Lockfile resolution experiments ran in scratch copies with `--package-lock-only --ignore-scripts`. Registry and OSV queries were read-only.

---

## TL;DR

| Question                                                                                                 | Answer                                                                                                                                                                                                                                                                                                                                                                                                                              |
| -------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Can a compromised dependency reach **consumers** transitively?                                           | **No.** The published package has **0 runtime dependencies** and no install hooks. Nothing transitive can be swapped under the 176k weekly installs.                                                                                                                                                                                                                                                                                |
| Is any installed or locked package a **known-compromised version** (2025 incidents)?                     | **No match**, in the root lockfile, the installed `node_modules`, any of the 4 demo lockfiles, or **any historical version** of those lockfiles in git. OSV also returned 0 `MAL-*` (malicious-package) records across 1,244 name@version pairs.                                                                                                                                                                                 |
| How big is the dev attack surface?                                                                       | **933 installed packages**: 821 lockfile entries plus npm's bundled copy, 857 unique name@version, 724 unique names. **22** direct dev deps, **18** of them on `^` ranges.                                                                                                                                                                                                                                                         |
| Which dev deps have install scripts?                                                                     | **Only one:** `@parcel/watcher@2.6.0` (through jest → jest-haste-map), `install: node scripts/build-from-source.js`. It does nothing unless `npm_config_build_from_source=true`. The root `prepare: husky` also runs on every `npm install`.                                                                                                                                                                                        |
| `npm audit`                                                                                              | Root: **41 (6 low, 35 moderate, 0 high/critical), all dev-only**. They come from 3 advisories, 2 of them in npm's own bundled deps pulled in by `semantic-release`. `--omit=dev`: **0**. All 4 demos: **0**.                                                                                                                                                                                                                         |
| Biggest real risk                                                                                         | **The maintainer machine is the spreading vector.** A long-lived npm publish token sits in `~/.npmrc` on the same machine where about 930 third-party packages run on every install, test, commit, build and release. A Shai-Hulud-style compromise of **any** dev dependency could steal it and publish a malicious version to 176k weekly installs. There is no provenance, so consumers can't tell a hijacked publish from a real one. |

Findings by severity: **1 High, 2 Medium, 3 Low, 3 Info.**

---

## 1. Consumers: the published package (FINE, a real strength)

Commands:

```console
$ npm view @zootools/email-spell-checker version dependencies optionalDependencies peerDependencies scripts dist.attestations --json
{ "version": "1.13.0",
  "scripts": { ..., "prepare": "husky install", "release": "...", ... } }   # no dependencies / optionalDependencies / peerDependencies keys at all
                                                                             # no dist.attestations (no provenance)
$ npm pack @zootools/email-spell-checker@1.13.0 --ignore-scripts   # into a scratch dir
npm notice total files: 29        # LICENSE, README.md, package.json, dist/**/*.js + .d.ts only
                                  # no binding.gyp, no .node binaries, no setup/bun files
```

The root `package-lock.json` has `"dependencies": {}` for the root package, and 0 of 964 lockfile entries are non-dev (`nonDev=0`).

- **0 runtime deps.** A hijacked `chalk` or `debug` can't reach a consumer *through* this package.
- **No `preinstall`/`install`/`postinstall` in the published manifest.** The published `prepare` script (`husky install`) **doesn't run** when a consumer installs from the registry tarball. npm only runs `prepare` for git, directory or local installs. Running it would also fail harmlessly, since husky isn't a runtime dependency.
- `"files": ["dist/**/*"]` keeps the tarball tight: 29 files, no sources, tests or config.
- Registry signatures exist (`dist.signatures`), but there's **no `dist.attestations`**, so no provenance. See SC-01.

**Residual consumer risk:** it's the package itself. `dist/` is compiled by `tsc` on the maintainer's laptop and published from there. Anything that compromises that laptop or the token, or the `typescript` package used at build time, reaches consumers directly. That's why the maintainer-side findings below matter.

---

## 2. Dependency inventory and install-time scripts

### Counts

```console
$ node scratchpad/scripts/lock.js package-lock.json
== package-lock.json: lockfileVersion=2 entries=964 nonDev=0 missingIntegrity=143 nonSha512=32 nonRegistryResolved=0
 hasInstallScript: @parcel/watcher@2.6.0 (dev)

$ node scratchpad/scripts/scan.js .        # walks node_modules/**/package.json (read-only)
installed packages: 933
with install-time hooks:
  node_modules/@parcel/watcher@2.6.0
    install: node scripts/build-from-source.js
lock vs installed drift: none

$ npm ls --all --parseable | wc -l
     934                                   # 933 + root
```

| Metric                                                           | Value                                                    |
| ---------------------------------------------------------------- | -------------------------------------------------------- |
| Direct devDependencies                                           | 22 (18 on `^`, 4 exact: commitizen, `@types/node`, `@types/trim`, ts-node) |
| Lockfile entries                                                 | 964 (821 real tree entries + 143 bundled inside `npm`)   |
| Installed packages in `node_modules`                             | 933                                                      |
| Unique name@version / unique names                               | 857 / 724                                                |
| Runtime (non-dev) packages                                       | **0**                                                    |
| Packages with `preinstall`/`install`/`postinstall` or `binding.gyp` | **1:** `@parcel/watcher@2.6.0`                        |
| Lockfile vs installed drift                                      | none                                                     |

### Install hooks in detail

| Package                  | Path in tree                                           | Hook                                         | What it does today                                                                                                                                                                                       |
| ------------------------ | ------------------------------------------------------ | -------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@parcel/watcher@2.6.0`  | jest → @jest/core → jest-haste-map → @parcel/watcher   | `install: node scripts/build-from-source.js` | It only runs `node-gyp rebuild` if `npm_config_build_from_source === 'true'`. Otherwise it's a no-op, and the prebuilt binary comes from the optional `@parcel/watcher-<platform>` packages. Not needed. |
| root project             | -                                                      | `prepare: husky`                             | Runs on every `npm install` and `npm publish`. It executes `node_modules/husky` code (`^9.1.7`, single maintainer).                                                                                         |

Practical consequence: **`ignore-scripts=true` breaks nothing today** except automatic husky hook setup, which can be run explicitly with `npm run prepare`.

Install scripts are **only one** execution vector. When a malicious version is in `node_modules`, its code runs again on:

- `npm test`: jest, ts-jest, babel, about 300 packages
- every `git commit`, through husky: `npx lint-staged` → eslint, typescript-eslint, eslint-plugin-n, prettier; and `npx cz` → the commitizen fork
- `npm run build`: typescript
- `npm publish`: `prepare` → husky

All of these run as the maintainer's user with read access to `~/.npmrc`, `~/.ssh`, `~/.gitconfig`, `gh` credentials and environment tokens. `ignore-scripts` narrows the window to "next time the tool is used". It doesn't close it. The real controls are the release-age cooldown, deliberate lockfile updates and token hygiene.

---

## 3. Known-compromised versions (2025 incidents): explicit check

### Watch list used

| Incident                                                     | Packages and malicious versions checked                                                                                                                                                                                                                                                                                                                          |
| ------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 2025-09-08, "qix" account hijack (chalk/debug)               | chalk 5.6.1, debug 4.4.2, ansi-styles 6.2.2, supports-color 10.2.1, strip-ansi 7.1.1, ansi-regex 6.2.1, wrap-ansi 9.0.1, color-convert 3.1.1, color-name 2.0.1, is-arrayish 0.3.3, slice-ansi 7.1.1, color 5.0.1, color-string 2.1.1, simple-swizzle 0.2.3, supports-hyperlinks 4.1.1, has-ansi 6.0.1, chalk-template 1.1.1, backslash 0.2.1, error-ex 1.3.3, proto-tinker-wc 0.1.87 |
| 2025-09-09, DuckDB                                           | duckdb, @duckdb/node-api, @duckdb/node-bindings 1.3.3; @duckdb/duckdb-wasm 1.29.2                                                                                                                                                                                                                                                                                |
| 2025-09-15+, Shai-Hulud worm (seed)                           | @ctrl/tinycolor 4.1.1, 4.1.2. The ~500 other worm-published packages are covered by the OSV `MAL-*` sweep below.                                                                                                                                                                                                                                                 |
| 2025-07-18, "Scavenger" (eslint-config-prettier maintainer phished) | eslint-config-prettier 8.10.1, 9.1.1, 10.1.6, 10.1.7; eslint-plugin-prettier 4.2.2, 4.2.3; synckit 0.11.9; @pkgr/core 0.2.8; napi-postinstall 0.3.1; got-fetch 5.1.11, 5.1.12; is 3.3.1, 5.0.0. **Directly relevant: this repo uses eslint-config-prettier and eslint-plugin-prettier.**                                                                 |
| 2025-11, Shai-Hulud 2.0 and later waves                      | File and string IOC sweep (`setup_bun.js`, `bun_environment.js`, `truffleSecrets.json`, `actionsSecrets.json`, `cloud.json`, `shai-hulud*` workflows, strings `Shai-Hulud`, `trufflehog`, `npmjs.help`, the known `webhook.site` UUID), plus the OSV `MAL-*` sweep.                                                                                                |

### Results

```console
$ node scratchpad/scripts/ioc.js package-lock.json demos/*/package-lock.json
== package-lock.json: COMPROMISED MATCHES: NONE
   watched names present: ... ansi-styles@6.2.3, chalk@5.6.2, debug@4.4.3, error-ex@1.3.2,
   eslint-config-prettier@10.1.8, eslint-plugin-prettier@5.5.7, is-arrayish@0.2.1, napi-postinstall@0.3.8,
   strip-ansi@7.2.0, supports-color@10.2.2, supports-hyperlinks@3.2.0, synckit@0.11.13, synckit@0.12.3, wrap-ansi@9.0.2, @pkgr/core@0.3.6 ...
== demos/javascript/package-lock.json:  COMPROMISED MATCHES: NONE
== demos/node-express/package-lock.json: COMPROMISED MATCHES: NONE   (debug@2.6.9)
== demos/react/package-lock.json:       COMPROMISED MATCHES: NONE   (chalk@4.1.2, debug@4.3.4, ...)
== demos/vue/package-lock.json:         COMPROMISED MATCHES: NONE

# OSV malicious-package database (MAL-*) + advisories for every locked name@version
$ node scratchpad/scripts/osv.js package-lock.json demos/*/package-lock.json
== package-lock.json: queried 857 name@version; with any OSV record: 3; MALICIOUS (MAL-*): 0
   deepmerge@4.3.1: GHSA-gcqx-w48m-w2h4
   glob@13.0.6: GHSA-3g3m-2fjr-6pw4
   minimatch@10.2.5: GHSA-g3hv-75wg-m249
== demos/javascript: queried 1;   MAL-*: 0
== demos/node-express: queried 73;  MAL-*: 0
== demos/react: queried 245; MAL-*: 0
== demos/vue: queried 68;  MAL-*: 0

# Sanity check that OSV does flag the real malicious versions (positive control)
chalk@5.6.1 -> MAL-2025-46969 | debug@4.4.2 -> GHSA-4x49-vf9v-38px,MAL-2025-46974
@ctrl/tinycolor@4.1.1 -> MAL-2025-47141 | eslint-config-prettier@10.1.7 -> GHSA-f29h-pxvx-f335,MAL-2025-6022

# Git history: was a malicious version EVER committed in any lockfile?
$ git log --all --oneline -S"chalk/-/chalk-5.6.1" -- package-lock.json 'demos/*/package-lock.json'   # (repeated for all 23 versions above)
chalk-5.6.1: 0 commits, debug-4.4.2: 0 commits, ..., eslint-config-prettier-10.1.6/10.1.7: 0 commits, napi-postinstall-0.3.1: 0 commits

# File/string IOC sweep of node_modules
$ find node_modules demos -name setup_bun.js -o -name bun_environment.js -o -name 'shai-hulud*' -o -name truffleSecrets.json ...   -> (none)
$ grep -rlE 'shai-hulud|Shai-Hulud|trufflehog|webhook\.site|bb8ca5f6-...|npmjs\.help' node_modules                -> (none)
$ git branch -a | grep -i shai ; ls .github   -> no shai-hulud branch, no workflows directory

# Registry signature verification of everything installed
$ npm audit signatures
933 packages have verified registry signatures
213 packages have verified attestations
```

**Verdict: no known-compromised package is present now or in lockfile history.**

There's a near-miss worth stating plainly. The tree currently holds `chalk@5.6.2`, `debug@4.4.3`, `supports-color@10.2.2`, `ansi-styles@6.2.3`, `eslint-config-prettier@10.1.8` and `synckit@0.11.13`. Each is the clean version published **right after** the malicious one. The lockfile was regenerated long after those windows closed, so the project was never exposed. But the same `^` ranges with no cooldown would have resolved to the malicious versions if the lockfile had been regenerated during those 2–6 hour windows (SC-03).

`npm audit signatures` only proves the registry served the bytes. A hijacked account's publish is also validly signed: chalk 5.6.1 was. It isn't a defense against account takeover.

This check covers the lockfiles and `node_modules` of this repo only. It can't tell whether a malicious version was ever installed **globally**, through `npx`, or in another project on this machine during the 2025 windows. If there's any doubt, check `~/.npm/_cacache` and rotate tokens (SC-01).

---

## 4. Lockfiles

```console
$ node scratchpad/scripts/lock.js package-lock.json demos/*/package-lock.json
== package-lock.json:                   lockfileVersion=2 entries=964 nonDev=0  missingIntegrity=143 nonSha512=32 nonRegistryResolved=0
== demos/javascript/package-lock.json:   lockfileVersion=2 entries=1   nonDev=1  missingIntegrity=0   nonSha512=0  nonRegistryResolved=0
== demos/node-express/package-lock.json: lockfileVersion=2 entries=73  nonDev=73 missingIntegrity=0   nonSha512=0  nonRegistryResolved=0
== demos/react/package-lock.json:        lockfileVersion=2 entries=246 nonDev=6  missingIntegrity=0   nonSha512=0  nonRegistryResolved=0  hasInstallScript: fsevents@2.3.3 (optional)
== demos/vue/package-lock.json:          lockfileVersion=2 entries=68  nonDev=24 missingIntegrity=0   nonSha512=0  nonRegistryResolved=0  hasInstallScript: fsevents@2.3.3 (optional)
```

- **Non-registry `resolved` URLs** (git, http, tarball, file): **0** in all 5 lockfiles. Everything resolves from `https://registry.npmjs.org/`. FINE.
- **Integrity:** all 821 real entries have an `integrity` hash. FINE.
  - The 143 entries without one are all `inBundle: true` under `node_modules/npm/node_modules/*`, which is npm's own bundled deps. The `npm@11.21.2` tarball's sha512 covers them. FINE.
  - 32 legacy entries use **sha1-only** integrity, e.g. `once@1.4.0`, `wrappy@1.0.2`, `inflight@1.0.6`, `concat-map@0.0.1`, and `color-name@1.1.3` / `has-flag@3.0.0` under `@ryansonshine/cz-conventional-changelog`. SC-08, Info.
- **Demos** lock the library itself at `1.8.3` (javascript, node-express) and `1.12.0` (react, vue) from the registry, with `^1.8.3` ranges. Demos aren't published (`files: dist/**`), aren't installed (no `demos/*/node_modules`), and their lockfiles are clean. Info only.
- **`overrides` block** (`package.json:137-140`):
  ```json
  "overrides": { "glob@>=9.0.0": "^14.0.6", "minimatch@>=7.0.0": "^11.0.8" }
  ```
  - It works for the regular tree: all non-bundled glob copies resolve to 14.0.6 and minimatch to 11.0.8.
  - Overrides **can't reach `bundleDependencies`**, so `node_modules/npm/node_modules/glob@13.0.6` and `minimatch@10.2.5` stay vulnerable. That's the source of 35 of the 41 audit findings.
  - The override **targets are `^` ranges**. They float like any other range when the lock is regenerated, and they override every glob ≥9 and minimatch ≥7 consumer. Prefer exact targets: SC-03, R4.
- **Lock is in sync** with `package.json`. Running `npm install` against it changes nothing:
  ```console
  $ cp package.json package-lock.json scratch/sync && cd scratch/sync && npm install --package-lock-only --ignore-scripts
  up to date in 557ms
  LOCK UNCHANGED by npm install (in sync)
  ```

---

## 5. `npm audit`

Each lockfile was run from a scratch copy containing only `package.json` and `package-lock.json`, with `npm audit --ignore-scripts --json` and `npm audit --omit=dev`:

| Project               | Total | Critical | High | Moderate | Low | `--omit=dev` (shipped/runtime) |
| --------------------- | ----- | -------- | ---- | -------- | --- | ------------------------------ |
| **root (library)**    | 41    | 0        | 0    | 35       | 6   | **0**                          |
| demos/javascript      | 0     | 0        | 0    | 0        | 0   | 0                              |
| demos/node-express    | 0     | 0        | 0    | 0        | 0   | 0                              |
| demos/react           | 0     | 0        | 0    | 0        | 0   | 0                              |
| demos/vue             | 0     | 0        | 0    | 0        | 0   | 0                              |

The 41 root findings are 3 advisories propagated up the dependency chain:

| Advisory                                                               | Vulnerable node                                     | Pulled in by                                    | Count |
| ---------------------------------------------------------------------- | --------------------------------------------------- | ----------------------------------------------- | ----- |
| GHSA-3g3m-2fjr-6pw4: glob AbortSignal bypass (moderate)                | `node_modules/npm/node_modules/glob@13.0.6` (bundled) | semantic-release → @semantic-release/npm → npm  | 35 moderate, shared with the next row |
| GHSA-g3hv-75wg-m249: minimatch globparts DoS (moderate)                | `node_modules/npm/node_modules/minimatch@10.2.5` (bundled) | same                                            | (as above) |
| GHSA-gcqx-w48m-w2h4: deepmerge prototype poisoning (low)               | `node_modules/deepmerge@4.3.1`                      | jest → jest-config, ts-jest                     | 6 low |

- **All dev-only, none shipped.** The npm `fixAvailable` suggestions (downgrade semantic-release to 21.1.2, downgrade jest to 25.1.0) are major **downgrades**. Don't apply them.
- Exploitability here is negligible. glob/minimatch only run inside npm-as-a-library during `semantic-release`, which this repo never runs (no CI). deepmerge only merges jest config written by the maintainer.
- Removing the unused semantic-release stack takes the root to **6 low / 0 moderate**. Verified in scratch: see SC-04.

---

## 6. Findings

### SC-01: Long-lived npm publish token on a machine that runs about 930 third-party packages; no provenance (High)

- **Affected:** `~/.npmrc` (maintainer machine), `package.json:16` (`release`), npm package settings.
- **Evidence:**
  ```console
  $ sed -E 's/=.*/=<redacted>/' ~/.npmrc
  //registry.npmjs.org/:_authToken=<redacted>
  $ awk -F= '/_authToken/{print substr($2,1,4)"... len="length($2)}' ~/.npmrc
  npm_... len=40          # modern-format token; granular vs. legacy and its expiry can't be told offline
  $ npm view @zootools/email-spell-checker maintainers dist.attestations
  1 maintainer, no dist.attestations
  ```
  No token-like environment variables were found (`NPM_TOKEN`, `NODE_AUTH_TOKEN`, `GH_TOKEN`, `GITHUB_TOKEN`).
- **Why High, not Critical:** exploitation first needs an upstream compromise of one of the 724 dev packages, or a phishing hit. But that's exactly what happened in 2025:
  - **Scavenger**, July 2025, hit `eslint-config-prettier` and `eslint-plugin-prettier`, both direct deps here.
  - **qix**, September 2025, hit `chalk`, `debug` and `supports-color`, all present here.
  - **Shai-Hulud**, September and November 2025: its payload runs from `preinstall`/`postinstall`, reads `~/.npmrc` and environment tokens, runs `npm whoami`, and **republishes every package the token can publish** with the payload injected.
- **PoC (conceptual, not executed):**
  1. A malicious patch of any `^` dev dep, for example `prettier@3.10.2` with a `postinstall`, is published.
  2. The maintainer runs `npm install` or `npm update`, or adds a dependency. The lock regenerates and the hook runs. Without an install hook, the code runs on the next `git commit` instead, through lint-staged → prettier.
  3. The payload reads `//registry.npmjs.org/:_authToken` and publishes `@zootools/email-spell-checker@1.13.1` with a backdoored `dist/index.js`.
  4. 176k weekly installs on `^1.x` pick it up. With 0 deps and no provenance, consumers have nothing to tell it apart from a real release.
- **Consumer impact:** arbitrary JS in every browser and Node app that bundles the library. That reaches signup forms with email addresses, cookies and session tokens on the page, and server environment variables.
- **Fix:** R1 (trusted publishing and provenance; remove the local token), R2 (`npm ci`-based release), R3 (cooldown).

### SC-02: The release script runs `npm install`, tests before installing, and publishes the local working tree (Medium)

- **Affected:** `package.json:16`: `"release": "npm run test && npm install && npm run build && npm publish"`.
- **What actually happens.** Verified in scratch copies.
  1. **With an in-sync lockfile, `npm install` doesn't pull fresh versions.** It's effectively a no-op: "up to date", lock byte-identical. The brief's worry that it "pulls fresh versions right before publish" only comes true when `package.json` and the lockfile disagree.
  2. **When they disagree, `npm install` silently re-resolves at release time.** That happens if a dep range was edited, the lock was deleted, or there was a merge conflict. `npm ci` would fail instead. A full fresh resolution of today's `package.json` changes 55 versions and adds or removes 344 tree positions; the lock is also upgraded to lockfileVersion 3:
     ```console
     $ cp package.json scratch/fresh && npm install --package-lock-only --ignore-scripts
     fresh resolution: changed 55 added 224 removed 120 lockfileVersion 3
     ```
  3. `npm install` **runs lifecycle scripts**: root `prepare` → husky, plus any dependency install hooks it (re)installs. They run immediately before `npm publish`, in a shell where the publish token is readable.
  4. **The order is wrong.** Tests run against the *old* `node_modules`, then `install` may change the tree, and then `build`, which is what ships, uses an **untested** tree.
  5. `npm publish` packs **whatever is in the local `dist/` and working tree**. Nothing checks that the git tree is clean or matches a tag. With no provenance, nobody can audit this afterwards.
- **Why Medium:** it needs a lockfile/manifest mismatch or a compromised tree to matter. But it sits on the one path where the token is used, and its output goes straight to consumers.
- **Fix:** R2.

### SC-03: Every dev dep floats on `^` with no minimum-release-age, no update bot, and the lockfile was just fully regenerated (Medium)

- **Affected:** `package.json:50-73` (18 of 22 devDependencies on `^`), `package.json:137-140` (`overrides` targets on `^`). No `.npmrc`, no `.github/dependabot.yml`, no Renovate config.
- **Evidence.** The lockfile was regenerated in #46/#47 on 2026-11-13. How old each locked version was at that moment:
  ```console
  $ node scratchpad/scripts/ages.js package-lock.json 2026-11-13T03:44:46-08:00
  name@version: 729 unknown time: 0
  < 1 days old at lock time: 7
  < 3 days old at lock time: 19
  < 7 days old at lock time: 33
  < 14 days old at lock time: 66
  youngest: node-releases@2.0.64 0.0d, electron-to-chromium@1.5.485 0.4d, baseline-browser-mapping@2.11.37 0.6d,
            @semantic-release/github@12.0.11 0.7d, enhanced-resolve@5.27.0 0.8d, graceful-fs@4.2.12 1.0d,
            glob@14.0.6 1.0d, prettier@3.10.1 1.2d, @babel/*@7.29.14 1.7d ...
  ```
  - **33 packages were less than 7 days old and 7 were less than 1 day old.** One, `node-releases`, was published hours before it was locked.
  - The 2025 malicious versions were live for about 2 hours (qix), about 1–2 days (Scavenger) and hours to days (Shai-Hulud waves) before removal.
  - A 7-day cooldown would have blocked every one of those incidents.
  - Direct dev deps by age at lock time: prettier 0.7d, typescript-eslint 3.3d, globals 11.5d, eslint 13.4d. `husky` and `@types/jest` have **1 maintainer** each. The `@ryansonshine/*` commitizen fork has **1 maintainer** and hasn't been published since 2022-05-19.
- **Nuance:** with a committed lockfile and `npm ci`, ranges only matter when the lock is regenerated. That happens on `npm install <pkg>`, `npm update`, dependency PRs, conflict resolution or lock deletion. That's exactly how #46/#47 were produced. Exact pins alone don't help much, because transitive deps still float on regeneration. The **cooldown is the control that matters**; pins make updates deliberate and reviewable.
- **Fix:** R3, R4.

### SC-04: Unused or redundant release tooling doubles the attack surface (Low)

- **Affected:** `package.json:52-54,58,68 (devDependencies)` and `config.commitizen`, `release`; `.husky/prepare-commit-msg`.
- **Evidence.** Measured in scratch copies with `npm uninstall --package-lock-only --ignore-scripts`:
  | Tree                                                                                                          | Lockfile entries | `npm audit`             |
  | ------------------------------------------------------------------------------------------------------------- | ---------------- | ----------------------- |
  | Current                                                                                                       | 964 (821 + 143 bundled npm) | 6 low, 35 moderate |
  | without `semantic-release`, `@semantic-release/git`, `conventional-changelog-conventionalcommits`             | 546              | -                       |
  | without `@ryansonshine/commitizen`, `@ryansonshine/cz-conventional-changelog`                                  | 876              | -                       |
  | **without both**                                                                                              | **443 (-54%)**   | **6 low, 0 moderate**   |
- Two release mechanisms exist. `semantic-release` is configured in `package.json` but **never runs**: there's no `.github/workflows` and no CI. The manual `npm run release` is what actually publishes. The semantic-release stack bundles a full copy of `npm` (143 packages) and `@semantic-release/github`, and it's the source of all 35 moderate audit findings.
- The commitizen fork is unmaintained (single maintainer, last publish 2022) and runs on **every interactive `git commit`** through `.husky/prepare-commit-msg` → `npx cz --hook`.
- **Fix:** R5. Which release path to keep is the maintainer's decision.

### SC-05: Husky hooks use `npx`, which can fetch from the registry if the local bin is missing (Low)

- **Affected:** `.husky/pre-commit:1` (`npx lint-staged`), `.husky/prepare-commit-msg:5` (`npx cz --hook`).
- If `node_modules` is missing or partial, or if commitizen is later removed per SC-04 but the hook stays, `npx cz` resolves the **registry package named `cz`**. That's an unrelated third-party package, not commitizen, and it gets executed after a prompt. `npx lint-staged` would fetch the latest `lint-staged` with no lockfile or cooldown.
- **PoC (do not run):** `rm -rf node_modules/.bin/cz && git commit` → npx offers to install `cz@latest` from the registry.
- **Fix:** husky 9 already puts `node_modules/.bin` on `PATH`, so call the bins directly or forbid installs:
  ```sh
  # .husky/pre-commit
  npx --no-install lint-staged      # or simply: lint-staged
  # .husky/prepare-commit-msg
  exec < /dev/tty && npx --no-install cz --hook || true
  ```

### SC-06: 41 dev-only `npm audit` findings (Low)

See §5. None are shipped and none are realistically exploitable here. Fix: R5 (drop semantic-release) clears 35. The 6 deepmerge lows need a jest release that drops or patches deepmerge; don't apply the suggested downgrade.

### SC-07: The one install script, `@parcel/watcher@2.6.0`, is unnecessary (Info)

It's a no-op unless `npm_config_build_from_source=true` (§2). There's no existing exposure, but it's the only package that needs an exception once install scripts are blocked. It should be **denied**, not allowed (R3).

### SC-08: 32 sha1-only integrity entries; lockfileVersion 2 (Info)

- These are legacy packages published before sha512 integrity existed. A collision attack would also need control of the registry-served tarball, so the practical risk is very low.
- Moving to lockfileVersion 3 drops the legacy v1 `dependencies` section and halves the lockfile diff surface, which makes malicious lock edits easier to spot in review.
- **Fix:** regenerate with npm ≥ 9 when the deliberate, cooldown-gated refresh happens (R3).

### SC-09: The demos depend on the library through `^1.8.3` (Info)

If the library itself were hijacked (SC-01), running `npm install` in a demo would pull the malicious version. Demos aren't shipped, have no `node_modules`, and are clean today (0 vulns, 0 `MAL-*`, registry-only). No action is needed beyond applying the same `.npmrc` to `demos/*` if they're ever installed.

---

## 7. Hardening steps, prioritized

These are proposals only. Nothing was changed. Each step says which finding it closes.

### R1 (P0, SC-01): Move publishing off the laptop and stop keeping a long-lived token there

1. **Rotate the token now** if there's any doubt about past exposure. Then **delete `//registry.npmjs.org/:_authToken` from `~/.npmrc`**. Day-to-day work (install, test, lint) needs no token for public packages.
2. **Publish through npm Trusted Publishing (OIDC) from GitHub Actions.** No stored token is needed, and **provenance is attached automatically**, so consumers can verify that `dist/` came from a specific commit and workflow. Then, in the npm package settings, set *Publishing access → "Require two-factor authentication and disallow tokens"*. I couldn't verify the current setting without logging in; please check it.
   ```yaml
   # .github/workflows/release.yml (sketch)
   name: release
   on:
     push:
       tags: ['v*']
   permissions:
     contents: read
     id-token: write        # OIDC for npm trusted publishing + provenance
   jobs:
     publish:
       runs-on: ubuntu-latest
       environment: npm     # optional: require manual approval
       steps:
         - uses: actions/checkout@<full-commit-sha>        # pin actions by SHA
         - uses: actions/setup-node@<full-commit-sha>
           with: { node-version: 24, registry-url: 'https://registry.npmjs.org' }
         - run: npm install -g npm@^11.5.1                 # trusted publishing needs npm >= 11.5.1
         - run: npm ci --ignore-scripts
         - run: npx --no-install osv-scanner --lockfile=package-lock.json || true   # or the OSV action, see R6
         - run: npm run typecheck && npm test && npm run build
         - run: npm publish                                 # provenance is automatic with trusted publishing
   ```
3. If local publishing stays for now, use `npm login` with 2FA right before each release instead of a stored token. Newer npm web logins create short-lived session tokens. Run `npm logout` afterwards, and never keep `NPM_TOKEN` in a shell profile.
4. Consumers can then check releases with `npm audit signatures`. Mention it in the README and SECURITY policy.

### R2 (P0, SC-02): Make the release reproducible

```jsonc
// package.json "scripts" (sketch)
"release": "git diff --quiet HEAD && npm ci && npm run typecheck && npm test && npm run build && npm publish"
```

- `npm ci` installs **exactly** the lockfile. It fails if `package.json` and the lockfile disagree, and it wipes `node_modules`, so nothing stale or injected survives.
- Install, then test, then build: the tree you tested is the tree you build with.
- `git diff --quiet HEAD` refuses to publish uncommitted changes. Better still, publish from CI (R1).

### R3 (P0/P1, SC-03, SC-07, SC-01): Project `.npmrc` with a cooldown, blocked install scripts and no git deps

Create `/.npmrc` and copy it into `demos/*` if those are ever installed:

```ini
# Only install versions published at least 7 days ago (npm min-release-age, value in days).
# The 2025 malicious versions (chalk/debug, eslint-config-prettier, Shai-Hulud) were pulled within hours to days.
min-release-age=7
# Emergency escape hatch for a security fix you must take today:
# min-release-age-exclude=some-package

# Don't run dependency install hooks. Explicit `npm run <script>` still works.
# Note: this also skips the root "prepare" (husky). Run `npm run prepare` once after cloning.
ignore-scripts=true

# Refuse git/github: dependencies (none today, so keep it that way).
allow-git=none

# New deps get exact versions instead of ^.
save-exact=true
```

- `min-release-age`, `min-release-age-exclude`, `allow-git` and `allowScripts` exist in the npm 11.20.0 installed here (`npm config ls -l`; `docs/content/using-npm/config.md`). Older npm silently ignores unknown keys, so also add `"engines": { "npm": ">=11.10" }` or document the minimum. **Verify the exact minimum version** with `npm help config` before relying on it.
- npm 11.20 also has a per-project **install-script allowlist** in `package.json` (`allowScripts`), managed with `npm approve-scripts` / `npm deny-scripts`. It's advisory today (it warns), and npm says a future release will block unreviewed scripts. Deny the only script in the tree:
  ```console
  npm deny-scripts @parcel/watcher           # writes "allowScripts": { "@parcel/watcher": false } style entry
  npm approve-scripts --allow-scripts-pending # read-only: lists anything new that wants to run install scripts
  ```
  `ignore-scripts=true` is the enforcing control. `allowScripts` documents intent and becomes enforcing later.
- Equivalents if you move tools:
  - pnpm: `minimumReleaseAge: 10080` (minutes) and `onlyBuiltDependencies: []` in `pnpm-workspace.yaml`. pnpm 10 already blocks dependency build scripts by default.
  - Yarn 4: `npmMinimalAgeGate: "7d"` and `enableScripts: false` in `.yarnrc.yml`.
  - Bun: `install.minimumReleaseAge` and `trustedDependencies`.

### R4 (P1, SC-03): Exact pins and deliberate, cooldown-gated updates

1. Pin the direct devDependencies to the versions already in the lock, e.g. `"typescript": "5.9.3"`, `"prettier": "3.10.1"`. The `npm pkg set` commands below change `package.json`; that should happen in the fix pass, not this audit.
   ```console
   npm pkg set devDependencies.typescript=5.9.3 devDependencies.prettier=3.10.1 ...   # etc. for all 18 caret ranges
   ```
   **`typescript` matters most:** its output *is* the shipped `dist/`.
2. Pin the override targets exactly:
   ```json
   "overrides": { "glob@>=9.0.0": "14.0.6", "minimatch@>=7.0.0": "11.0.8" }
   ```
3. Let a bot propose updates *with a cooldown*, so a human reviews lockfile diffs instead of running `npm update` ad hoc:
   ```yaml
   # .github/dependabot.yml
   version: 2
   updates:
     - package-ecosystem: npm
       directory: /
       schedule: { interval: weekly }
       cooldown:
         default-days: 7
         semver-major-days: 30
       groups:
         dev-dependencies:
           dependency-type: development
       open-pull-requests-limit: 5
     - package-ecosystem: github-actions
       directory: /
       schedule: { interval: monthly }
       cooldown: { default-days: 7 }
   ```
   or with Renovate:
   ```json
   { "extends": ["config:recommended"], "minimumReleaseAge": "7 days", "rangeStrategy": "pin", "internalChecksFilter": "strict" }
   ```

### R5 (P1, SC-04, SC-05, SC-06): Trim dev dependencies. Decision needed.

These are options for the maintainer. Nothing was changed.

- **Pick one release mechanism.**
  - Keep the manual or CI release (R1/R2): remove `semantic-release`, `@semantic-release/git`, `conventional-changelog-conventionalcommits` and the `release` config. That removes about 418 tree entries and all 35 moderate audit findings.
  - Or adopt semantic-release **in CI only**, with trusted publishing, and delete `npm run release`.
- **Commitizen:** the `@ryansonshine/*` fork is unmaintained and single-maintainer. Either drop it and the `prepare-commit-msg` hook (conventional commits can be checked with a small `commit-msg` regex hook, or enforced on PR titles), or switch to upstream `commitizen` plus `cz-conventional-changelog`. Fix the `npx` calls either way (SC-05).
- Smaller cleanups: `@types/trim` (0.1.1, 2020), `ts-node` (10.2.1, 2021; check whether anything still needs it, since jest uses ts-jest), and `@types/node@12.20.11` (2021).

### R6 (P2): Continuous scanning in CI

There's no CI today. When R1 adds a workflow, also add a cheap PR check:

```yaml
# .github/workflows/deps.yml (sketch)
on: [pull_request]
permissions: { contents: read }
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<sha>
      - uses: actions/setup-node@<sha>
        with: { node-version: 24 }
      - run: npm ci --ignore-scripts
      - run: npm audit --omit=dev --audit-level=low        # shipped tree must stay at 0
      - run: npm audit signatures                          # registry signatures/attestations
  osv:
    uses: google/osv-scanner-action/.github/workflows/osv-scanner-reusable-pr.yml@<sha>   # catches MAL-* malicious-package records
```

Also install the **Socket** GitHub app (free for OSS). It flags new install scripts, network or filesystem access, obfuscation and maintainer changes in dependency PRs, which catches account-takeover releases that have no CVE yet. Turn on GitHub secret scanning and push protection on the repo.

### Summary checklist

| #  | Action                                                                                      | Closes        | Effort |
| -- | ------------------------------------------------------------------------------------------- | ------------- | ------ |
| R1 | Remove local token; trusted publishing with provenance; "disallow tokens" on the package    | SC-01         | M      |
| R2 | `release` = clean tree check → `npm ci` → test → build → publish                            | SC-02         | S      |
| R3 | `.npmrc`: `min-release-age=7`, `ignore-scripts=true`, `allow-git=none`, `save-exact=true`; deny `@parcel/watcher` | SC-03, SC-07  | S      |
| R4 | Exact pins (typescript first), exact override targets, Dependabot/Renovate with cooldown    | SC-03         | S      |
| R5 | Drop the unused release stack and the commitizen fork; `npx --no-install` in husky hooks    | SC-04/05/06   | S      |
| R6 | CI: `npm audit --omit=dev`, `npm audit signatures`, OSV-Scanner, Socket                     | detection     | S      |

---

## 8. Checked and FINE

- Published package: 0 `dependencies`, `optionalDependencies` or `peerDependencies`; no install hooks; tarball limited to `dist/`, README, LICENSE and package.json.
- No known-compromised version (2025 qix/chalk-debug, DuckDB, Shai-Hulud seed, Scavenger/eslint-config-prettier, `is`) in the root lockfile, the installed `node_modules`, any demo lockfile, or **any historical commit** of those lockfiles.
- OSV `MAL-*` check across all 1,244 locked name@version pairs: 0 malicious. The positive control confirmed OSV flags the real malicious versions.
- No Shai-Hulud IOC files or strings in `node_modules`; no `shai-hulud` branch; no `.github/workflows` that a worm could have planted or abused.
- All 933 installed packages have valid registry signatures; 213 also have provenance attestations.
- Lockfiles: 0 non-registry `resolved` URLs (no git, http or tarball deps); every non-bundled entry has an integrity hash; installed tree equals lockfile (no drift); lockfile in sync with `package.json`.
- Only one dependency install hook exists (`@parcel/watcher`), and it's inert.
- `npm audit --omit=dev`: 0 for root and all demos; demos 0 overall.
- No token-like environment variables. Only a single registry `_authToken` line exists in `~/.npmrc`; its value wasn't printed.

## 9. Reproduction: exact commands

The helper scripts used for this audit were in the session scratchpad (`lock.js`, `scan.js`, `ioc.js`, `osv.js`, `ages.js`). Their logic is fully described above and can be recreated in a few lines of Node. All installs ran against **scratch copies** of `package.json` and `package-lock.json`, never in the repo.

```sh
export PATH=/opt/homebrew/bin:$PATH        # node v26.13.0, npm 11.20.0
# Consumers
npm view @zootools/email-spell-checker version dependencies optionalDependencies peerDependencies scripts dist.attestations --json
npm pack @zootools/email-spell-checker@1.13.0 --ignore-scripts          # in a scratch dir
# Inventory and install hooks (read-only)
node lock.js package-lock.json demos/*/package-lock.json
node scan.js .                                                          # walks node_modules/**/package.json, checks pre/install/post + binding.gyp, drift
npm ls --all --parseable | wc -l
npm ls @parcel/watcher npm
# Audit (per scratch copy: root, javascript, node-express, react, vue)
npm audit --ignore-scripts --json ; npm audit --omit=dev --ignore-scripts
npm audit signatures                                                    # in repo root, read-only
# Compromised versions
node ioc.js package-lock.json demos/*/package-lock.json
node osv.js package-lock.json demos/*/package-lock.json                 # POST https://api.osv.dev/v1/querybatch
git log --all --oneline -S"<pkg>/-/<pkg>-<badversion>" -- package-lock.json 'demos/*/package-lock.json'
find node_modules -name setup_bun.js -o -name bun_environment.js -o -name 'shai-hulud*' -o -name truffleSecrets.json
grep -rlE 'shai-hulud|Shai-Hulud|trufflehog|webhook\.site|npmjs\.help' node_modules
# Release flow behaviour (scratch copies)
npm install --package-lock-only --ignore-scripts      # with lock: "up to date", lock byte-identical
npm install --package-lock-only --ignore-scripts      # without lock: 55 changed / 224 added / 120 removed
npm uninstall --package-lock-only --ignore-scripts semantic-release @semantic-release/git conventional-changelog-conventionalcommits @ryansonshine/commitizen @ryansonshine/cz-conventional-changelog
# Release-age of locked versions
node ages.js package-lock.json 2026-11-13T03:44:46-08:00   # registry packument "time" per locked version
# npm feature availability
npm config ls -l | grep -E 'min-release-age|allow-git|ignore-scripts'
```

**Not done, by design:** no `npm install` or `npm ci` in the repo or demos, no publish or login, no `npm whoami` or `npm token list` (both would use the token), and no change outside this file. No PoC test file was added under `test/security/`: every finding here concerns process and configuration, and none can be shown as a unit test against `src/`.

# Release pipeline and published 1.13.0 integrity

Scope: the risk that an attacker publishes a malicious version of `@zootools/email-spell-checker`, and whether the 1.13.0 that is on npm right now is clean.
Audit date: 2026-11-13. Read-only: nothing was published, installed in the repo, or changed outside this file.
Commands were run with `PATH=/opt/homebrew/bin:$PATH`. `<S>` is the session scratch dir.

## Verdict

- **Published 1.13.0 is clean.** The `dist/` in the tarball is byte-identical to a fresh `tsc` build of the `v1.13.0` tag's `src/`. `package.json` in the tarball is identical to the tag's. No install hooks, no network or obfuscated code, no extra files.
- **The release process is the weak point.** One maintainer, a long-lived token in `~/.npmrc`, local-machine publish, no CI, no provenance, no SECURITY.md. One compromised laptop or token means a malicious release that reaches about 176k weekly downloads.
- No Critical or High findings about the artifact. Two Medium findings about the pipeline.

## 1. Published 1.13.0 vs a clean build

```
cd <S>/pub && npm pack @zootools/email-spell-checker@1.13.0 && mkdir x && tar xzf *.tgz -C x
  package size 12.5 kB, 29 files; sha512 integrity Xd+O8ZoR2/fKo...jK/zrqQKUcAA==
  shasum d3301172feab392846d5fda03b7c7b178eb597aa
npm view ...@1.13.0 gitHead   ->  ca0a5e4e0e0fc31444e1505e9dd24eead0f58d2f
git rev-parse v1.13.0         ->  ca0a5e4e0e0fc31444e1505e9dd24eead0f58d2f   (match)
```

Tarball contents: `LICENSE`, `README.md`, `package.json`, and 26 files under `dist/` (`.js` + `.d.ts` for each of the 13 modules). Nothing else.

Two comparisons:

1. Against HEAD (51ec86a) `src/`, built with `node_modules/.bin/tsc -p tsconfig.build.json --outDir <S>/build` (not into `dist/`).
   - The only difference is `dist/lib/types.d.ts`: `export { ... }` in the tarball vs `export type { ... }` in the HEAD build.
   - That is explained by a legitimate later change to `src/lib/types.ts` (`git diff --stat v1.13.0 HEAD -- src` shows only that file, +7/-1).
2. Against the exact tag: `git archive v1.13.0 src tsconfig*.json`, then the same build into `<S>/tagbuild`.
   - `diff -r <S>/pub/x/package/dist <S>/tagbuild` gives **IDENTICAL**.

Code review of the tarball JS:

```
grep -rnE "https?:|require\(|eval|new Function|fetch|process\.|child_process|atob|\\x[0-9a-f]{2}" dist --include='*.js'
```

- The only hits are relative `require("./...")` between the package's own modules and one comment URL (the sift3 reference, in `sift3-distance.js`).
- No `eval`, dynamic `Function`, network, filesystem, environment, `Buffer`, hex-escape or minified code.
- `dist/index.js` is 19 lines.

`package.json` in the tarball:
- Identical to the tag's `package.json` (`diff` empty).
- `scripts` has **no** `preinstall`, `install` or `postinstall`. It has `prepare: "husky install"`.
- npm does **not** run `prepare` when installing from the registry (only for git, local or `npm publish`/`pack` of the package itself), so consumers do not execute it. The dev-only script and the `devDependencies` and `release` config shipped in the manifest are harmless noise.
- No `dependencies` (zero runtime deps).

Older versions (`npm view @zootools/email-spell-checker@<v> scripts dependencies`):

| Version | Install-time scripts | Runtime dependencies |
|---|---|---|
| 1.0.0 | only `prepare: husky install` | `trim`, `merge`, `assert`, `js-levenshtein` |
| 1.8.3 | only `prepare: husky install` | none |
| 1.12.0 | only `prepare: husky install` | none |

No version I checked had an install hook. I did not diff the code of every old version. 1.0.0 had four runtime deps, and later versions dropped them.

## 2. Registry metadata

```
npm view @zootools/email-spell-checker maintainers dist-tags dist.attestations dist.signatures _npmUser
maintainers = 'ferreiro <ferreiro.me@gmail.com>'      (single maintainer)
dist-tags   = { latest: '1.13.0' }
dist.signatures = 2 ECDSA registry signatures (keyid SHA256:DhQ8wR5A...)
dist.attestations = (absent)                          -> NO provenance
_npmUser    = ferreiro <ferreiro.me@gmail.com>
repository  = git+https://github.com/smashsend/email-spell-checker.git
```

Version timeline (`npm view ... time`): created 2022-10-21. Releases 1.0.0 to 1.11.0 were 2022-10-21 to 2022-10-24. 1.12.0 was 2023-01-18. **1.13.0 was 2026-11-13T11:36Z**, a gap of about 3.8 years. A stale package that suddenly gets a new release is the pattern an attacker would also produce, so provenance matters more here.

Odd versions: `0.0.0-development` is published (a semantic-release placeholder). Versions 1.9.x and 1.10.x are missing (1.8.3 then 1.10.0). Neither is exploitable. The `latest` tag points at 1.13.0, which is what we verified.

Registry signatures prove that npm served the file. They do **not** prove it was built from this repo. Only provenance (attestations) does that, and there are none.

`npm pack --dry-run` of the local tree (HEAD, no `dist/` present):

```
Tarball Contents: LICENSE 1.1kB, README.md 10.4kB, package.json 3.7kB   total files: 3
```

- `files: ["dist/**/*"]` is an allowlist, so tests, `demos/`, `.env`, `.husky`, `.github` and `src` can never ship. Good.
- But `npm publish` right now would ship **no code at all**, because `dist/` is gitignored and not built. `npm run release` builds before publishing, so it is safe only if that script is used. A plain `npm publish` publishes an empty package.
- `dist/` is not in git (`.gitignore` has `dist/`, `git ls-files | grep ^dist` is empty), so it **cannot be stale vs src/**. Staleness is only possible in the maintainer's working copy at publish time. The `release` script rebuilds, so it is fine. The 1.13.0 tarball is verified current.

## 3. Findings

### RI-1: Publishing from a laptop with a long-lived token, no provenance (Medium)

- **Where:** `package.json:21` (`"release": "npm run test && npm install && npm run build && npm publish"`). `~/.npmrc` exists (mode 600) and contains an `//registry.npmjs.org/:_authToken=` line. Env vars `NPM_TOKEN` and `NODE_AUTH_TOKEN` are not set. Value not read or printed.
- **What I can't tell:** whether the token is classic or granular, its expiry, or whether it bypasses 2FA. Listing tokens needs an authenticated call, which I did not make. The maintainer should check on npmjs.com.
- **PoC / scenario:** an attacker with the token (malware on the dev machine, a leaked dotfile backup) runs `npm publish` of 1.13.1 with a payload. No review, no CI trace, no attestation. Consumers on `^1.13.0` pick it up on the next install. The `+esm` CDN URL in the README is unpinned and serves the new version to browsers within the CDN's cache window.
- **Impact:** supply-chain compromise of every downstream app, browser and Node. Severity is Medium, not High, because exploitation needs a prior compromise of the maintainer, and the package has no runtime deps and a small surface. Its blast radius is large, though.
- **Also:** `npm install` inside `release` can rewrite the lockfile at publish time and runs the repo's lifecycle scripts (`prepare`) on the publishing machine.
- **Fix:** see the checklist below.

### RI-2: Single maintainer, no repo-side release controls, no disclosure policy (Medium)

- **Where:** repo has no `.github/workflows/`, no `SECURITY.md`, no `CODEOWNERS`. Commits are unsigned (`git log --format=%G?` returns `N`). One npm maintainer.
- **Impact:** no second pair of eyes between a commit and a publish. Researchers have no private channel, so they would file public issues or stay silent. I can't see GitHub settings (branch protection, tag rules, 2FA) from here. Check them in the UI.
- **Fix:** see the checklist.

### RI-3: README CDN snippet is unpinned and has no SRI (Low)

- **Where:** `README.md:94` and `demos/html/index.html:46` import `https://cdn.jsdelivr.net/npm/@zootools/email-spell-checker/+esm`, which resolves to **latest**. The pin advice is on line 100 and only pins to a major (`@1`).
- **Why not higher:** a `<script type="module">` `import` cannot carry an `integrity` attribute, so SRI is not directly possible for this pattern. Pinning an exact version is the practical control.
- **Impact:** a malicious or broken future release lands in every site that copied the snippet, with no consumer action.
- **Fix:** show an exact pin as the default (`@1.13.0/+esm`). For SRI, use a classic script with a pinned file and `integrity`/`crossorigin`, or vendor the file or bundle it. Example (hash must be generated at release time):
  ```html
  <script src="https://cdn.jsdelivr.net/npm/@zootools/email-spell-checker@1.13.0/dist/index.js"
          integrity="sha384-..." crossorigin="anonymous"></script>
  ```
  Note that `dist/index.js` is CommonJS (`require`), so it will not run in a browser as a plain script. Either keep the pinned `+esm` URL, or publish a real browser bundle (UMD/IIFE) to make SRI possible. That is a product decision, not decided here.

### RI-4: `.env` is not tracked (Info, resolved)

- Brief said `.env` is tracked. At HEAD it is **not**: commit 51ec86a (#48) removed it and added it to `.gitignore` (`git ls-files | grep -i env` is empty; `git check-ignore -v .env` shows `.gitignore:21`).
- It was tracked from the first commit (e2636d3) until #48. The last content was only:
  ```
  TS_NODE_IGNORE="false"
  TS_NODE_FILES="true"
  ```
  (checked with `git show 51ec86a^:.env`). These are debug flags, not secrets. There is no secret in history for this file.
- It never shipped to npm (`files` allowlist; not in the 1.13.0 tarball).
- Residual risk: none. Keep `.env*` ignored.

### RI-5: `prepare: husky` / `husky install` lifecycle (Info)

- The script runs on `npm install` in the repo (contributors and the release machine), not for consumers. Combined with RI-1 it means `npm install` in `release` executes dev tooling on the machine holding the token. Prefer `npm ci --ignore-scripts` in CI, and drop the `npm install` step from `release`.
- The `prepare` script is needless in the published manifest, but harmless.

## 4. Checked and fine

- Tarball `dist/` byte-identical to a clean build of the tagged source; `gitHead` equals the tag commit.
- No `preinstall`/`install`/`postinstall` in 1.0.0, 1.8.3, 1.12.0 or 1.13.0; zero runtime deps in 1.13.0.
- No network, `eval`, filesystem, `process` or obfuscated code in the shipped JS.
- `files` allowlist prevents shipping `.env`, tests, demos, `src`.
- `dist/` is gitignored and absent from the repo, so no stale committed build.
- `.env` not tracked and held only `TS_NODE_*` flags.
- npm registry signatures are present on 1.13.0.
- `npm audit signatures` in this repo reported 213 packages with verified attestations. That covers dev dependencies, not this package.

## 5. Release-hardening checklist

Do these in order. Items marked UI need the repo or npm owner's settings pages (I can't verify or change them).

1. **npm account (UI):** enable 2FA with a security key or passkey, and set "Require two-factor authentication and disallow tokens" on the package once Trusted Publishing works (step 4). Add a second maintainer, ideally on a different org or person, with 2FA.
2. **Revoke or replace the token in `~/.npmrc`:** after step 4 works, run `npm token revoke` for it (or revoke it in the UI). If a token is still needed, use a granular token limited to this package, publish-only, short expiry, 2FA enforced.
3. **GitHub repo (UI):**
   - Protect `main`: require PR, one review, status checks, no force pushes, signed commits if feasible.
   - Add a tag ruleset for `v*` (restrict creation and deletion to maintainers).
   - Add a GitHub Environment `npm-publish` with required reviewers; the publish job uses it as a manual gate.
   - Add `CODEOWNERS` for `.github/` and `package.json`.
   - Enable Dependabot alerts, secret scanning and push protection, and private vulnerability reporting.
4. **npm Trusted Publisher (UI):** package settings, "Trusted Publisher", GitHub Actions, org/user `smashsend`, repo `email-spell-checker`, workflow `release.yml`, environment `npm-publish`. This needs npm CLI 11.5.1+ and Node 22.14+ (the version of both used here is newer).
5. **Add the workflow** below. Provenance is generated automatically with trusted publishing; `--provenance` is explicit and harmless.
6. **Change the `release` script** so nobody publishes from a laptop by mistake, for example `"prepublishOnly": "npm run build && npm test"` and remove `npm install` from `release` (do not use `npm publish` locally).
7. **Add `SECURITY.md`** (supported versions, a private contact or GitHub private advisory link, response times).
8. **README:** pin exact versions in the CDN snippet (RI-3), mention `npm audit signatures` and the provenance badge, recommend lockfiles and `npm ci`.
9. **Verify after the first CI release:** `npm view @zootools/email-spell-checker dist.attestations` is non-empty, and the package page shows a "Built and signed on GitHub Actions" badge. Consumers verify with `npm audit signatures`.

### Sample workflow (text only; not created in the repo)

semantic-release is already configured in `package.json`, so this reuses it. If you prefer tag-triggered manual releases, replace the last step with `npm publish --provenance --access public`.

```yaml
# .github/workflows/release.yml
name: release
on:
  push:
    branches: [main]
permissions:
  contents: read
concurrency: release
jobs:
  release:
    runs-on: ubuntu-latest
    environment: npm-publish        # required reviewers = manual approval gate
    permissions:
      contents: write               # tag + GitHub release
      issues: write
      pull-requests: write
      id-token: write               # OIDC for npm trusted publishing + provenance
    steps:
      - uses: actions/checkout@<full-commit-sha>   # pin actions by SHA
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: actions/setup-node@<full-commit-sha>
        with:
          node-version: 24          # npm >= 11.5.1 required for trusted publishing
          registry-url: https://registry.npmjs.org
      - run: npm ci --ignore-scripts
      - run: npm test
      - run: npm run build
      - run: npm audit signatures
      - run: npx semantic-release
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          NPM_CONFIG_PROVENANCE: 'true'
          # no NPM_TOKEN: authentication is the OIDC identity
```

Caveats:
- `@semantic-release/git` pushes a release commit to `main`. With branch protection this needs a bypass or a GitHub App token. Alternatively drop `@semantic-release/git` and keep the version out of the repo.
- Add `publishConfig: { "provenance": true, "access": "public" }` to `package.json` if you want it enforced for any publisher.
- Do not use `pull_request_target` or run untrusted PR code in this workflow.

## 6. Out of scope / not verifiable from here

- GitHub org settings (2FA enforcement, branch protection, who has write access).
- npm token type, scopes and expiry (needs login).
- Whether the maintainer's machine is itself clean.
- Other sub-threads are editing `src/` and `test/security/` in the same tree; nothing in this report depends on them.

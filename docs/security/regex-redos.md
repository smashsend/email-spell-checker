# Regex injection & ReDoS audit

Scope: every regular expression and string-pattern API in `src/` of
`@zootools/email-spell-checker` 1.13.0 (working tree at `51ec86a`, which matches the
published 1.13.0 tarball byte-for-byte in the relevant files). I also compared
1.12.0 (published 2023-01-18) for the historical TLD `RegExp` sink.

PoC tests: `test/security/regex-redos.spec.ts` (28 tests, all green; 3 are
`test.failing` because they describe the open issue RR-01).

## Method

- **Inventory:** grepped `src/` for `RegExp`, regex literals and every pattern API
  (`replace`, `replaceAll`, `split`, `match`, `matchAll`, `search`, `test`, `exec`).
  The spec turns this inventory into a test (`RR-INV`), so a new pattern API in src
  fails the build until someone re-audits it.
- **Static ReDoS check:** used [`recheck`](https://makenowjust-labs.github.io/recheck/) 4.6.2
  (pure-JS backend, offline, installed with `--ignore-scripts` into a scratch dir,
  not into the repo). As a control I also ran it on the well-known bad trim regex
  `/\s\s*$/`. It flagged that one as `vulnerable / polynomial`, so the checker is
  working.
- **Dynamic timing:** compiled `src/` with `tsc` into a scratch dir and timed each
  path with `process.hrtime` on Node v26.13.0 (Apple Silicon). The timings are
  averages over 2000 runs for the fast paths and single runs for the large inputs.

## Inventory and verdicts

| # | Location | Pattern / API | Input source | Verdict |
|---|----------|---------------|--------------|---------|
| 1 | `src/lib/helpers/encode-email.ts:21` | `.replace(/%20/g, ' ')` | end-user email (after `encodeURI`) | **Safe.** Literal pattern with no quantifiers. recheck: `safe` |
| 2 | `encode-email.ts:22` | `.replace(/%25/g, '%')` | same | **Safe.** recheck `safe`. Because `%20` is replaced first, a literal `%20` typed by the user round-trips correctly (`%2520` → `%20`) |
| 3 | `encode-email.ts:23` | `.replace(/%5E/g, '^')` | same | **Safe.** recheck `safe` |
| 4 | `encode-email.ts:24` | `.replace(/%60/g, '\`')` | same | **Safe.** recheck `safe` |
| 5 | `encode-email.ts:25` | `.replace(/%7B/g, '{')` | same | **Safe.** recheck `safe` |
| 6 | `encode-email.ts:26` | `.replace(/%7C/g, '\|')` | same | **Safe.** recheck `safe` |
| 7 | `encode-email.ts:27` | `.replace(/%7D/g, '}')` | same | **Safe.** recheck `safe` |
| 8 | `src/lib/helpers/trim.ts:1,25` | `/\s/.test(ch)` inside a right-trim loop | end-user email | **Safe.** It matches one character per call, so the loop is O(n). It only runs if `String.prototype.trim` is missing, which is dead code on every engine since ES5 |
| 9 | `trim.ts:18` | `.replace(/^\s\s*/, '')` | end-user email | **Safe.** It is anchored at `^`, so it is tried at one start position only. recheck: `safe / linear`. Same dead-code caveat as #8. Note that the copied `trim` package's *right* trim (`/\s\s*$/`) is the quadratic one, and this file correctly avoids it with a loop |
| 10 | `src/lib/helpers/parse-email.ts:8` | `.split('@')` | end-user email | **Safe.** String separator, no regex. O(n) |
| 11 | `parse-email.ts:27` | `.split('.')` | end-user domain | **Safe.** String separator. O(n) |
| 12 | `src/lib/suggest-email.ts:99-102` | `closestDomain.replace(email.secondLevelDomain, closestSecondLevelDomain)` | pattern: end-user SLD. Replacement: entry from `secondLevelDomains` (developer config) | **Pattern side safe** (a string pattern is literal, so there is no regex injection). It always hits the right position. **Replacement side: RR-01 (Low)** |
| 13 | `suggest-email.ts:114-118` | TLD swap via `slice` + concatenation | end-user TLD, `topLevelDomains` | **Safe.** No pattern API. This fixes the ≤ 1.12.0 `new RegExp(tld + '$')` sink (see RR-02) |
| — | all of `src/` | `new RegExp` / `RegExp(` | — | **None present.** There is no regex-injection sink in 1.13.0 |
| — | `src/lib/config/index.ts` | — | — | No pattern APIs. The default lists contain only LDH labels (no `$`) |
| — | `indexOf` on `KNOWN_UNSUGGESTED_DOMAINS`, `secondLevelDomains`, `topLevelDomains` (`suggest-email.ts:29,45,46,88`) | strict equality | user input / config | **Safe.** Not pattern-based. O(list) |

Options cannot reach any regex. `domains`, `topLevelDomains` and `secondLevelDomains`
are only used through `===`, `indexOf`, the distance function and (for SLDs) as the
*replacement* string in #12. None of them is ever compiled into a pattern.

## Findings

### RR-01: `$`-patterns in a custom `secondLevelDomains` entry are expanded by `String.prototype.replace`

- **Severity: Low.** This is a correctness bug with negligible security impact.
  Only the developer-supplied `secondLevelDomains` list can trigger it, and the
  default list has no `$`. An attacker who controls that list can already make the
  library suggest any string they like, so `$&`/`$'` give them nothing new. The only
  real effect is that output differs from the configured value, which matters only
  if an app builds the list from untrusted or tenant-supplied data.
- **Affected:** `src/lib/suggest-email.ts:99-102` (also `dist/lib/suggest-email.js:81`
  in the published 1.13.0).
- **What happens:** when the replacement argument is a string, `replace` expands
  `$&` (the match), `` $` `` (text before the match), `$'` (text after the match) and
  `$$` (a literal `$`). `$1` and `$<name>` stay literal because the pattern is a
  string with no groups.
- **PoC** (`domains: ['example.org'], topLevelDomains: ['xyz']`, email `u@hotmail.xyz`):

  | `secondLevelDomains` | expected `domain` | observed `domain` |
  |---|---|---|
  | `['hotmail$&']` | `hotmail$&.xyz` | `hotmailhotmail.xyz` |
  | `["hotmail$'"]` | `hotmail$'.xyz` | `hotmail.xyz.xyz` |
  | ``['hotmail$`']`` | `hotmail$`.xyz` | `hotmail.xyz`, the same as the input, yet still returned as a "suggestion" |
  | `['hotmail$$']` | `hotmail$$.xyz` | `hotmail$.xyz` |
  | `['hotmail$1']` | `hotmail$1.xyz` | `hotmail$1.xyz` (correct) |

  Tests: three `test.failing` cases in `RR-01` (`$&`, `$'`, `` $` ``). Flip them to
  `test` once this is fixed.
- **Other questions asked by the brief, answered:**
  - *Can an end user cause this?* No. The end user controls the **pattern** (their
    SLD). A string pattern is matched literally, so `u@hotmai$'.org` is correctly
    suggested as `hotmail.org`. `encodeURI` keeps `$`, `'` and `&`, so these
    characters do reach this code, and they are harmless there.
  - *Does `replace` hit the first occurrence instead of the SLD position?* It hits
    the first occurrence, but that is always the SLD. `secondLevelDomain` is
    `domain.split('.')[0]`, so `domain` starts with it and the first occurrence is
    at index 0. PoC: `u@hotmial.hotmial.zz` becomes `hotmail.hotmial.zz`, so only the
    leading label changes. An empty SLD never gets here, because
    `findClosestDomain` returns `undefined` for an empty `domain`.
  - The later TLD `slice` (`suggest-email.ts:114-118`) stays correct after an
    expansion, because the expansion only grows the prefix and the trailing TLD is
    untouched.
- **Recommended fix:** use the same string-slicing approach already used for the TLD:

  ```ts
  closestDomain =
    closestSecondLevelDomain +
    closestDomain.slice(email.secondLevelDomain.length);
  ```

  You could instead pass a function as the replacer
  (`closestDomain.replace(sld, () => closestSecondLevelDomain)`), but slicing makes
  the "prefix only" intent explicit. Separately, consider dropping custom-list
  entries that are not LDH (`/^[a-z0-9-]+$/i` per label) in
  `assert-valid-user-options.ts`.

### RR-02: Regex injection + polynomial ReDoS in TLD replacement (≤ 1.12.0). Fixed in 1.13.0

- **Severity: High for consumers still on ≤ 1.12.0. Fixed in 1.13.0 (current src).**
  The input is attacker-controlled end-user data (any signup or newsletter form),
  and versions before 1.13.0 had no length cap. Server-side use (Node, e.g.
  `demos/node-express`) blocks the event loop, which is a DoS of the whole process.
  In the browser it only freezes the attacker's own tab, which is not a security
  concern.
- **Affected (historical):** 1.12.0 `dist/lib/suggest-email.js:70`,
  `closestDomain.replace(new RegExp(email.topLevelDomain + '$'), closestTopLevelDomain)`.
  Removed by `c6e3cd5` (#39), first released in v1.13.0, which was published
  2026-11-13. 1.12.0 was the latest release for almost four years, so most of the
  ~176k weekly downloads are probably still on a vulnerable version until people
  upgrade.
- **PoC on 1.12.0** (`npm pack @zootools/email-spell-checker@1.12.0` into a scratch
  dir; this runs only the published code):
  - `run({ email: 'u@x.co)' })` → **throws** `Invalid regular expression: /co)$/: Unmatched ')'`.
    That is an uncaught exception from user input.
  - `run({ email: 'u@x.c+m' })` → returns `x.c+m`. The replacement silently fails
    because `+` is read as a regex quantifier.
  - The TLD `a*a*` is within sift3 distance 2 of `ai`/`am`, so the regex `/a*a*$/`
    is built and run against `aaa…a!.a*a*`:

    | n (`'u@' + 'a'.repeat(n) + '!.a*a*'`) | 1.12.0 | 1.13.0 |
    |---|---|---|
    | 300 | 39 ms | < 0.1 ms |
    | 1 000 | 217 ms | < 0.1 ms (capped) |
    | 3 000 | **5 087 ms** | < 0.1 ms (capped) |
    | 10 000 | > 2 min (aborted) | < 0.1 ms (capped) |

    The growth is roughly cubic: n start positions × the O(n²) `a*a*` split.
- **Status in 1.13.0:** fixed. `slice` replaces the regex, and MAX_INPUT_LENGTH=320
  provides defence in depth. Regression tests are in `RR-02` of the spec.
- **Recommended follow-up (the maintainer decides; I took no action):** publish a
  GitHub Security Advisory / CVE for "< 1.13.0", and consider `npm deprecate` on
  `<1.13.0` with an upgrade message, so `npm audit` flags it for downstream apps.

### RR-03: run() on worst-case inputs at the cap. No issue

- **Severity: Info (no issue).** Every regex is linear and the cap is checked before
  any work, at `suggest-email.ts:15`, on the raw UTF-16 length. The largest
  intermediate string is the `encodeURI` output. `encodeURI` turns each 3-byte
  character into 9 characters, so a 320-unit input encodes to at most about 2 880
  characters.
- **Timings (ms per `run()` call, average of 2000):**

  | 320-char input | ms |
  |---|---|
  | `'a@' + '😀'×159` (astral, ×6 encode expansion) | 0.059 |
  | `'a@' + '中'×318` (3-byte, ×9 encode expansion → 2 864 chars) | 0.071 |
  | `'a@' + ' '×317 + 'x'` | 0.020 |
  | `'a@' + '%'×318` | 0.036 |
  | `'a@' + '%20'×106` | 0.022 |
  | `'@'×320` | 0.003 |
  | `'a@' + '.'×318` | 0.020 |
  | `'a@' + 'gmail'×62 + '.com'` (316) | 0.008 |
  | `'a@x.' + 'c'×316` | 0.017 |
  | 321 chars | ~0 (returns `undefined` immediately) |

### RR-04: callers that bypass the cap (deep imports of helpers). No issue

The cap lives only in `suggestEmail`. `run` is the only public export, but the
helpers can be deep-imported from `dist/lib/helpers/*`. All of them are linear:

| Input | Time |
|---|---|
| `encodeEmail('😀'×1e6)` (12 M chars out) | 213 ms |
| `encodeEmail('😀'×1e7)` (120 M chars out) | 2 109 ms |
| `encodeEmail(' '×1e7)` | 383 ms |
| `trim(' '×1e7 + 'x')` (native) | 3.7 ms |
| fallback `/^\s\s*/` on `' '×1e7 + 'x'` | 4.9 ms |
| fallback right-trim loop on `' '×1e7` | 106 ms |
| `parseEmail('a' + '@a'×5e6 + '.com')` | 78 ms |
| `sift3('a'×1e7, 'b'×1e7)` | 292 ms |
| **control:** vulnerable `/\s\s*$/` on `'\t'×2e4 + '\0'` / `×4e4` | 165 ms / 657 ms (quadratic: 2× input → 4× time) |

Every helper grows by about 10× for 10× more input, so they are linear. Nothing
quadratic is reachable even without the cap. **Severity: Info.**

### RR-05: complexity of sift3 and findClosestDomain with large custom lists. Info

- `sift3Distance` (`src/lib/fuzzy-detection/sift3-distance.ts:21-39`) runs its outer
  loop at most `min(|s1|, |s2|)` times, with a fixed `maxOffset = 5` inner scan.
  That makes it **O(min(n, m))**: comparing `'xyz'` against a 10 M-char entry is
  instant.
- `findClosestDomain` (`src/lib/helpers/find-closest-domain.ts:27-45`) is a single
  pass, **O(D × min(L_user, L_entry))**, and it returns early on an exact match.
  `run()` calls it at most three times, once each for the domain, SLD and TLD lists.
- **Timings: `run()` with D entries in all three lists and no match:**
  1e3 → 0.49 ms, 1e4 → 6.8 ms, 1e5 → 64 ms, 1e6 → 677 ms (linear).
  Worst case: `findClosestDomain` with 1e5 entries of 2 880 chars against a 2 880-char
  domain took **838 ms**.
- **Verdict: Info.** The cost is linear and chosen by the developer. End users
  cannot grow the lists, and with the default lists (~90 domains) a call costs
  under 0.1 ms. A server that passes very large lists runs this on every
  keystroke or request. If so, it should document the cost or pre-filter by first
  letter or length. Custom `distanceFunction`s are called up to 3 × D times per
  `run()`, and their complexity is the developer's responsibility.

## Things checked and found fine

- No `new RegExp`/`RegExp()` anywhere in `src/` or in the published 1.13.0 `dist/`.
  There is no regex injection from the email or from any option.
- All 9 regex literals pass recheck as `safe` (8 `safe` and 1 `linear`). The control
  regex was flagged, which confirms the tool works.
- `split('@')` / `split('.')` use string separators, so they are literal and O(n).
- The SLD `replace` pattern is a literal string. End-user `$`, `(`, `)`, `+`, `*` and
  `|` in the email have no special meaning there (tested).
- The SLD `replace` always targets index 0 (tested with a repeated label).
- The TLD swap uses `slice`, so it is correct for metacharacters and does not throw
  (tested with `)`, `(` and `[`).
- MAX_INPUT_LENGTH is enforced before any work. The worst post-encoding size is
  about 2.9 k characters, and every path at the cap stays under 0.1 ms.
- The `trim` fallback paths are linear and dead on modern engines.

## Not covered here (other audit items)

XSS / HTML output of suggestions, `getOptions` falsy-threshold handling,
non-string entries in custom lists, callback behaviour, and fuzzing of
`parseEmail` edge cases. These are covered by the other `docs/security/*` reports.

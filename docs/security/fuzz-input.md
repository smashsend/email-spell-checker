# Fuzzing & hostile-input audit — `run()` / public API

Scope: `@zootools/email-spell-checker` v1.13.0 (`src/lib/run.ts` and everything it calls).
Evidence: `test/security/fuzz-input.spec.ts` (seeded mulberry32, ~14k generated cases, no new packages).
Audit only: nothing under `src/` was changed. Tests marked `test.failing` pass **while the bug exists**; when fixed they fail and the wrapper should be removed.

## Summary

| ID | Title | Severity |
|----|-------|----------|
| FZ-01 | Output is encodeURI'd, not HTML-escaped: `' & \` ( ) ; = { } \| ^ % space` reach `full` | Low (Info for correct callers) |
| FZ-02 | Non-ASCII / uppercase local part is mangled in the suggestion | Low (correctness) |
| FZ-03 | `domain` can contain input-derived `%XX`, homoglyph/zero-width bytes survive as percent-escapes | Low |
| FZ-04 | `0` thresholds ignored (`\|\|` fallback) | Low |
| FZ-05 | `run(null/undefined)` throws raw `TypeError` | Info |
| FZ-06 | `String.replace` replacement patterns (`$&`, `$1`) honoured for custom SLD lists | Info |
| FZ-07 | Callbacks / distanceFunction exceptions propagate; callbacks fire after computation | Info |
| FZ-08 | Malformed domains like `gmail..con` are "repaired" to a different valid-looking domain | Info |

**No crash, hang, prototype pollution or ReDoS was found.** No path suggests a lookalike (IDN homograph) domain. No Critical/High/Medium findings.

## Findings

### FZ-01 — Suggestion is percent-encoded, not HTML-escaped (Low)
- Where: `src/lib/helpers/encode-email.ts:17-30`, consumed in `suggest-email.ts:19`.
- PoC: `run({email: '"<img src=x onerror=alert(1)>"@gmail.con'})` →
  `full: '%22%3Cimg src=x onerror=alert(1)%3E%22@gmail.com'`. `<`, `>`, `"`, `\`, `[`, `]` are encoded, so the brief's example is **not** directly XSS-exploitable in element or double-quoted-attribute context.
  But `'`, `&`, `` ` ``, `(`, `)`, `;`, `=`, space, `{ } | ^` and `%` pass through unmodified (`x'&\`();={|}^%y@gmail.con` → address unchanged).
- Impact: a consumer that interpolates `full`/`address` into a **single-quoted** HTML attribute, an unquoted attribute (space + `onmouseover=…` survives, e.g. `a onfocus=alert(1) x@gmail.con`), a JS string with `'`, or an HTML entity context (`&`) can still be injected. The code comment already warns callers; the README/demos should say so explicitly. `innerHTML`/`dangerouslySetInnerHTML` with the raw `full` in a double-quoted attribute or text node is safe today only by accident of encodeURI.
- Fix: document "always escape on output" and/or return the user's original (unencoded) local part and let the caller escape (see FZ-02). Do not rely on encodeURI as a sanitizer.
- Tests: `output reflection` describe block.

### FZ-02 — Local part is lower-cased and percent-encoded (Low, correctness)
- Where: `suggest-email.ts:19` (`encodeEmail(opts.email.toLowerCase())`).
- PoC: `run({email:'josé@gmial.com'}).full === 'jos%C3%A9@gmail.com'`; `'John.Doe@gmial.com'` → `john.doe@…`. Lone `%` is ambiguous with real escapes.
- Impact: UI shows "Did you mean jos%C3%A9@gmail.com?" and clicking-to-apply writes a corrupted address; local parts are technically case-sensitive. Affects every internationalised (RFC 6531) user.
- Fix: parse on the lowercased/encoded copy only for matching, but build `address` from the original string slice. Test: `FZ-02` (`test.failing`).

### FZ-03 — `domain` is not restricted to `[a-z0-9.-]` (Low)
- Where: `suggest-email.ts:92-120`: only SLD/TLD segments are replaced; remaining input-derived parts of the domain are copied.
- PoC: `run({email:'a@‮gmial.con'})` → `domain: '%E2%80%AEgmial.com'`; `a@gmаil.con` → `gm%D0%B0il.com`; `a@<b>gmial.con` → `%3Cb%3Egmial.com`.
- Homograph analysis: the library only ever emits (a) a whole entry of the ASCII `domains` list, or (b) the input's own SLD/TLD with one segment swapped for an ASCII list entry. There is no confusable folding in either direction, so it **cannot turn a Cyrillic lookalike into the real ASCII domain nor the reverse** (`a@gmаil.com` → no suggestion). The only risk is a suggestion that retains an encoded foreign segment, which is visibly ugly rather than deceptive. Custom lists with non-ASCII entries are caller-controlled.
- Fix: if the domain portion contains anything outside `[a-z0-9.-]` after parsing, return `undefined` (hostnames in `domains` lists are ASCII/punycode). Test: `FZ-03` (`test.failing`).

### FZ-04 — Threshold `0` ignored (Low)
- Where: `src/lib/helpers/get-options.ts:14-19` (`userOptions.domainThreshold || DEFAULT`).
- PoC: `run({email:'a@gmail.con', domainThreshold:0, secondLevelThreshold:0, topLevelThreshold:0})` still suggests `gmail.com`. Same for `''`-style falsy values and `distanceFunction`.
- Impact: strict-mode consumers cannot disable fuzzy matching. Fix: `??`, or `typeof === 'number'`. Test: `FZ-04`.

### FZ-05 — `run(null | undefined)` (Info)
- `getOptions` dereferences before `assertValidUserOptions` (`run.ts:6-7`), so the error is `TypeError: Cannot read properties of null (reading 'email')` instead of `email must be a string`. Still a synchronous throw of an `Error` subclass; no safety impact. Test `FZ-05`.

### FZ-06 — `$` patterns in replacement (Info)
- `closestDomain.replace(sld, closestSecondLevelDomain)` (`suggest-email.ts:95-98`): replacement strings from **developer-supplied** `secondLevelDomains` containing `$&`/`$1`/`$'`/`` $` `` are expanded (`yahoo$&` → `yahooyaho…`). Default lists are safe and end users cannot influence the list, so not exploitable. Fix: use a function replacement, or slice like the TLD path. Test `FZ-06`.

### FZ-07 — Callback behaviour (Info)
- A throwing `suggested`/`empty`/`distanceFunction` propagates out of `run()` (`run.ts:10-15`). That is expected JS behaviour but means one bad callback aborts the caller's form handler; document it. `suggested` is read from the options object twice (`run.ts:10,13`, plus once in `getOptions`), so a getter-backed options object can observe differing values; `email` is read exactly once (verified).
- A `distanceFunction` returning `NaN` yields no suggestion; no hang.

### FZ-08 — Malformed domains are normalised (Info)
- `a@gmail..con` → `a@gmail.co` (TLD length computed from `.con`, `suggest-email.ts:112-117`). Harmless; suggestions for structurally invalid input should arguably be `undefined`. Fold into the FZ-03 validity check.

## Output charset table

Everything in `address`/`domain`/`full` has passed through `toLowerCase()` then `encodeURI()` then the six-escape restore in `encode-email.ts`.

| Class | In output? | Notes |
|-------|-----------|-------|
| `a-z`, `0-9`, `- _ . ~` | yes | |
| `A-F` | only as hex digits in `%XX` | input is lower-cased first |
| `! * ' ( ) ; : / ? # & = + $ ,` | **yes, raw** | encodeURI reserved/unreserved set. `'` `&` `(` `)` `;` `=` matter for HTML/JS injection |
| space, `` ` ``, `^`, `{`, `|`, `}` | **yes, raw** | restored by `encode-email.ts` |
| `%` | **yes, raw** | restored from `%25`; makes output ambiguous with escapes |
| `@` | in `address` only (multiple `@` allowed: `a@b@gmail.con`); never in `domain` | |
| `< > " \ [ ]` | **no** → `%3C %3E %22 %5C %5B %5D` | |
| control chars, NUL, CR/LF, tab | no → `%00`, `%0A`… (but leading/trailing whitespace is trimmed) | |
| non-ASCII (RTL U+202E, ZWSP U+200B, homoglyphs, emoji) | no → `%E2%80%AE`… | |
| lone surrogates | whole input rejected → `undefined` (#45) | |
| anything from custom lists | yes, verbatim | caller-controlled |

`domain` additionally contains only list entries or input segments restricted to the same set (see FZ-03).

## Checked and FINE

- **Non-string email** (null, undefined, numbers, NaN, arrays, `String` objects, symbols, functions, objects with `toString`/huge `length` getters): always a synchronous `Error` (or `TypeError` for null/undefined opts). The `toString` and `length` getters are never invoked; `getOptions` runs first but only copies references. Email getter read once; type-flipping getter cannot bypass validation.
- **Length**: inputs up to 5,000,000 chars return `undefined` in <50 ms (length check is first). Worst in-cap inputs (320 chars of `é`, emoji, `İ` expansion, 318 dots, 160 `a@`) stay well under 50 ms; 8,000 random cases max < 50 ms (jest+coverage). sift3 is O(n·m) with n ≤ ~2.9k after encode expansion; no hang observed.
- **Lone surrogates / malformed UTF-16**: `undefined`, never throws (random `fromCharCode` over the whole BMP in the fuzz).
- **RTL / zero-width / fullwidth / Cyrillic**: no throw; see FZ-03 for what is emitted; no lookalike domain is ever generated from them.
- **Many `@`, empty parts, `..`, `@`-only, leading `@`**: no throw; `a@@@gmail.con` → `undefined`; `a@b@gmail.con` → suggestion with address `a@b`.
- **`__proto__`, `constructor`, `toString`, `prototype`, `hasOwnProperty`** as local/SLD/TLD and as list entries: no throw; only `indexOf`/array iteration is used (no object-keyed lookups), `JSON.parse('{"__proto__":…}')` options cause no pollution.
- **Invalid option types** (`'x'`, `1`, `{}`, `{length:1e12}`): rejected by `assertValidUserOptions` with `Error`. Hostile list entries (empty, 5,000 chars, `$&`, NUL, lone surrogate): no throw, fast.
- **NaN / negative / ±Infinity thresholds**: no throw/hang.
- **Callbacks**: fire once with the returned value; exceptions propagate (FZ-07).
- **Regex safety**: no RegExp is built from input; the only regexes in the path are fixed (`/%20/g` etc.) and linear.

## Recommended fix order
1. FZ-02/03/08 together: build `address` from the original input, reject non-`[a-z0-9.-]` domains.
2. FZ-04 (`??`), FZ-05 (assert before `getOptions`), FZ-06 (function replacer).
3. Document FZ-01/FZ-07 in README.

## How to run
`npm test -- test/security/fuzz-input.spec.ts` — deterministic (fixed seeds `0xc0ffee`, `1337`, `99`, `2024`).
The timing assertions (<50 ms) can be flaky on a heavily loaded CI box; raise the bound rather than removing it.

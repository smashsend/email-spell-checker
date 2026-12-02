# Blind second-opinion security review

Reviewed 2026-11-13. Scope: every file under `src/`, including the public exports, options, callbacks, parser/encoder, configuration, distance algorithm, and both correction paths. No other file in `docs/security/` was opened. No source, package, demo, lockfile, or test file was modified. Neither root `AGENTS.md` nor root `CLAUDE.md` was present. This is an independent Codex review; model-family separation from other reviews was not independently verifiable from this thread.

Result: one Medium and one Low finding. No Critical/High issue established. This is a source audit of the current working tree, not a claim about the published artifact or domain registration status.

## SO-01 — Fallback synthesizes untrusted recipient domains and can delete subdomain labels

**Severity: Medium.** Attacker-controlled email text can produce a suggestion outside the configured full-domain list and different from the submitted domain, without changing configuration. Sending mail to an attacker requires the consumer to accept the suggestion (automatically or through its user) and the attacker to control that resulting domain. No particular example domain's ownership/availability is asserted. These prerequisites limit severity; the library itself sends no mail.

**Affected locations:** `src/lib/helpers/parse-email.ts:26–40`, `src/lib/suggest-email.ts:74–127`; default independent SLD/TLD lists at `src/lib/config/index.ts:55–168`.

The parser treats the first label as the SLD and *everything after it* as the TLD. The fallback then replaces that entire suffix using fuzzy matching. For `u@marigold.a.com`, `a.com` is considered a misspelled TLD and replaced with `com`, producing `u@marigold.com`. Both input and output have plausible DNS syntax, but they name different recipients under different registrable domains (`a.com` versus `marigold.com`). This is not merely correction of an invalid TLD. `marigold.com` is not in `POPULAR_DOMAINS`.

The same fallback also constructs provider names with unrelated suffixes: `u@hotmial.finance` becomes `u@hotmail.finance`, absent from the full-domain list. Independent SLD/TLD composition is explicitly intended in the configuration comments, but it cannot establish that a provider owns every resulting domain. Configured full domains are therefore candidates, not an allowlist. Even `{ domains: [], secondLevelDomains: [], topLevelDomains: ['com'] }` still turns `u@marigold.a.com` into `u@marigold.com`.

**Concrete PoCs:** the first three cases in the executable script below. Verified outputs are pasted below it.

**Consumer impact:** an application that auto-corrects registration, contact, billing, or recovery addresses can send personal information or verification links to a different mailbox owner. A user-facing “did you mean” suggestion can also lend credibility to a misleading recipient. An attacker still needs a means to influence the email input and control the destination; this is not automatic account takeover in all integrations.

**Recommended fix:** use explicitly approved full-domain targets for automatic correction. Before returning a changed domain, require membership in the configured full-domain set; retaining broader hints should be an explicit opt-in with documented recipient-ownership risks. If suffix correction remains, parse public suffixes/registrable domains correctly (including multi-label suffixes) and preserve subdomain labels, or conservatively skip fallback for domains outside a clearly supported structure. Proper suffix parsing alone does not make arbitrary provider/TLD combinations trustworthy. Add regression coverage for valid subdomains and unapproved provider/TLD combinations.

## SO-02 — Zero thresholds silently re-enable fuzzy correction

**Severity: Low.** A valid numeric option cannot disable fuzzy matching as requested. Security impact depends on a consumer using zero thresholds to prevent recipient changes, especially when mitigating SO-01. It does not independently introduce execution or read another user's data.

**Affected location:** `src/lib/helpers/get-options.ts:14–19`.

All three thresholds use `userValue || defaultValue`. Because `0` is falsy, it becomes the default `2`. An exact-match-only configuration therefore performs fuzzy correction in every path.

**Concrete PoCs:** with all three thresholds set to zero, `u@gmal.com` becomes `u@gmail.com`, `u@marigold.a.com` becomes `u@marigold.com`, and `u@hotmial.finance` becomes `u@hotmail.finance`. The script below asserts all three results.

**Consumer impact:** an application attempting to disable changes by setting the documented numeric thresholds to zero still changes recipient addresses if it consumes the returned suggestion. Explicitly passing empty domain/SLD/TLD arrays does work to disable their corresponding candidate searches; this finding concerns zero thresholds.

**Recommended fix:** use nullish/default-on-undefined handling, e.g. `domainThreshold: userOptions.domainThreshold ?? DEFAULT_CONFIG.domainThreshold`, and likewise for the other two thresholds. Validate thresholds as finite, nonnegative numbers. Add tests confirming that zero permits exact matches only and never creates a correction.

## Checked boundaries and non-findings

- **Regex injection / ReDoS:** user domain text is not compiled into a regular expression. Encoding uses fixed literal expressions, and TLD replacement uses slicing. Parentheses and `+` did not throw in the probes. The trim fallback uses anchored/simple whitespace processing; no catastrophic backtracking identified.
- **CPU/memory on email input:** the 320-code-unit check runs before encoding, parsing, and distance comparisons. Malformed UTF-16 is caught by the encoder. The default distance function advances its outer counter and has a constant maximum offset of five. With fixed default lists, work is bounded by the small input cap. Huge caller-provided lists/functions remain caller-controlled resource use, not an email-only DoS finding.
- **Prototype pollution:** no attacker-keyed object writes, recursive merges, or dynamic property assignments were found. `__proto__` in an email stays ordinary string data; a probe left `Object.prototype` unchanged.
- **Replacement strings:** SLD search uses a literal string at the beginning of the parsed domain. The replacement argument does interpret `$&`, `$``, and `$'`. Confirmed with a *caller-supplied*, invalid-DNS SLD `ab$&`: `u@abc.com` becomes `u@ababc.com`. Ordinary email input cannot inject these tokens into the default replacement candidates, which contain only normal domain labels. No independent remote injection established. Use concatenation/slicing or a replacement callback and validate configured labels as defense in depth.
- **HTML output (integration caveat, not standalone library XSS):** output is not HTML-escaped, as `encode-email.ts` explicitly states. The verified input `'onmouseover='alert(1)'@gmal.com` preserves the apostrophes. Interpolating its returned `full` into a single-quoted HTML attribute produces the example below. A consumer must use text nodes or context-appropriate escaping; `encodeURI` is not an HTML sanitizer. The library itself has no DOM/evaluation sink. I did not execute a browser XSS test or audit demos.
- **Type confusion:** email type and array/function container types are asserted. Array elements, numeric thresholds, and callback types are not fully validated. Malformed JS options can cause errors or nonsensical results, and user callbacks can throw. These require control of application configuration/code beyond an ordinary email string; no separate email-only security exploit was established. Do not treat `run` as validation of arbitrary JSON options.
- **Parsing/normalization:** multiple `@` characters, invalid DNS punctuation, and whole-address lowercasing are accepted behaviors; the function is not an RFC email validator. Consumers still need email ownership verification and must not treat the suggestion as authorization. No independent privilege bypass established from these behaviors alone.
- **External execution:** no network, filesystem, process, eval, or dynamic-import sinks in `src/`. Exact default provider matches and `mail.com` exit without suggestions. Public default arrays are mutable references, but mutation requires in-process caller code; no remote mutation path found.

## Reproduction and verification

Ran this script outside the repository with the existing local `ts-node`; no installation, build, or repository-wide mutation command was run. The script imports `src/`, not `dist/`. No Jest specs were added because this item owns only this report; the scratch assertions reproduce current vulnerable behavior without altering the suite. The full Jest suite was not run for this documentation-only audit. No unrelated compilation/test failure was encountered by the PoC run (`--transpile-only` does not check types).

Command used (exit 0):

```sh
npx --no-install ts-node --transpile-only --compiler-options '{"module":"commonjs","moduleResolution":"node"}' /tmp/email-second-opinion-verified.Oe1uP7/poc.ts
```

Recreate the following file outside the repository; adjust the absolute import path if reviewing another checkout:

```ts
const assert = require('assert');
const { run, POPULAR_DOMAINS } = require('/Users/ferreiro/Documents/Github/email-spell-checker/src');
const cases = [
 ['SO-01 subdomain deletion', {email:'u@marigold.a.com'}, 'marigold.com'],
 ['SO-01 composed provider', {email:'u@hotmial.finance'}, 'hotmail.finance'],
 ['SO-01 restricted lists', {email:'u@marigold.a.com', domains:[], secondLevelDomains:[], topLevelDomains:['com']}, 'marigold.com'],
 ['SO-02 domain zero', {email:'u@gmal.com', domainThreshold:0, secondLevelThreshold:0, topLevelThreshold:0}, 'gmail.com'],
 ['SO-02 TLD zero', {email:'u@marigold.a.com', domainThreshold:0, secondLevelThreshold:0, topLevelThreshold:0}, 'marigold.com'],
 ['SO-02 SLD zero', {email:'u@hotmial.finance', domainThreshold:0, secondLevelThreshold:0, topLevelThreshold:0}, 'hotmail.finance'],
];
for (const [label, options, expected] of cases) {
 const result = run(options);
 assert.strictEqual(result.domain,expected);
 if (label.startsWith('SO-01')) assert(!POPULAR_DOMAINS.includes(result.domain));
 console.log(label+': '+JSON.stringify(result));
}
for (const email of ['u@'+ 'a'.repeat(321),'u@\ud800.com','u@gmail.com','u@mail.com','u@__proto__.con','u@a).con','u@a+.con']) run({email});
assert.strictEqual(run({email:'u@'+'a'.repeat(321)}),undefined);
assert.strictEqual(run({email:'u@\ud800.com'}),undefined);
assert.strictEqual(({}).polluted,undefined);
console.log('Length/unicode/exact-domain/regex-metacharacter/prototype probes: PASS');
const html = run({email:"'onmouseover='alert(1)'@gmal.com"});
console.log('Unescaped HTML integration example: '+"<input value='"+html.full+"'>");
const replacement = run({email:'u@abc.com',domains:[],secondLevelDomains:['ab$&'],topLevelDomains:[],secondLevelThreshold:10});
console.log('Trusted invalid-DNS replacement token example: '+JSON.stringify(replacement));
console.log('All scratch assertions: PASS');
```

Actual output:

```text
SO-01 subdomain deletion: {"address":"u","domain":"marigold.com","full":"u@marigold.com"}
SO-01 composed provider: {"address":"u","domain":"hotmail.finance","full":"u@hotmail.finance"}
SO-01 restricted lists: {"address":"u","domain":"marigold.com","full":"u@marigold.com"}
SO-02 domain zero: {"address":"u","domain":"gmail.com","full":"u@gmail.com"}
SO-02 TLD zero: {"address":"u","domain":"marigold.com","full":"u@marigold.com"}
SO-02 SLD zero: {"address":"u","domain":"hotmail.finance","full":"u@hotmail.finance"}
Length/unicode/exact-domain/regex-metacharacter/prototype probes: PASS
Unescaped HTML integration example: <input value=''onmouseover='alert(1)'@gmail.com'>
Trusted invalid-DNS replacement token example: {"address":"u","domain":"ababc.com","full":"u@ababc.com"}
All scratch assertions: PASS
```

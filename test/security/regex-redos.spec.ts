/**
 * Security audit PoCs: regex injection, ReDoS and string-pattern APIs.
 * Report: docs/security/regex-redos.md
 *
 * Tests that still describe an OPEN issue are written as `test.failing`
 * (they pass while the bug exists and start failing once it is fixed, which
 * is the signal to flip them to a plain `test`). Everything else is a
 * regression guard for behaviour that is currently correct.
 *
 * Timing bounds are deliberately generous (10-100x the measured numbers in
 * the report) so they only trip on super-linear behaviour, not on a slow CI box.
 */
import * as fs from 'fs';
import * as path from 'path';
import run from '../../src/lib/run';
import encodeEmail from '../../src/lib/helpers/encode-email';
import trim from '../../src/lib/helpers/trim';
import parseEmail from '../../src/lib/helpers/parse-email';
import findClosestDomain from '../../src/lib/helpers/find-closest-domain';
import sift3Distance from '../../src/lib/fuzzy-detection/sift3-distance';

const SRC = path.join(__dirname, '..', '..', 'src');

function listTs(dir: string): string[] {
  return fs.readdirSync(dir).reduce<string[]>((acc, name) => {
    const full = path.join(dir, name);
    if (fs.statSync(full).isDirectory()) return acc.concat(listTs(full));
    return name.endsWith('.ts') ? acc.concat(full) : acc;
  }, []);
}

function elapsedMs(fn: () => unknown): number {
  const start = process.hrtime();
  fn();
  const [s, ns] = process.hrtime(start);
  return s * 1e3 + ns / 1e6;
}

// Strip line and block comments so commented-out code is not counted.
function code(file: string): string {
  return fs
    .readFileSync(file, 'utf8')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:])\/\/.*$/gm, '$1');
}

describe('RR-INV: pattern-API inventory of src/', () => {
  const files = listTs(SRC);

  test('no RegExp is ever constructed at runtime (no regex injection sink)', () => {
    for (const f of files) {
      expect(code(f)).not.toMatch(/\bRegExp\s*\(/);
    }
  });

  test('the set of pattern-API call sites matches the audited inventory', () => {
    // If this fails, a regex / pattern API was added or removed in src/:
    // re-audit it and update docs/security/regex-redos.md.
    const sites: string[] = [];
    const api = /\.(replace|replaceAll|split|match|matchAll|search|test|exec)\s*\(/g;
    for (const f of files) {
      const rel = path.relative(SRC, f).split(path.sep).join('/');
      code(f)
        .split('\n')
        .forEach((line) => {
          const m = line.match(api);
          if (m) m.forEach((call) => sites.push(`${rel}:${call.replace(/\s/g, '')}`));
        });
    }
    expect(sites.sort()).toEqual(
      [
        ...Array(7).fill('lib/helpers/encode-email.ts:.replace('),
        'lib/helpers/parse-email.ts:.split(',
        'lib/helpers/parse-email.ts:.split(',
        'lib/helpers/trim.ts:.replace(',
        'lib/helpers/trim.ts:.test(',
        'lib/suggest-email.ts:.replace(',
      ].sort()
    );
  });
});

describe('RR-01: SLD swap uses String.prototype.replace with a string replacement', () => {
  const base = {
    email: 'u@hotmail.xyz',
    domains: ['example.org'],
    topLevelDomains: ['xyz'],
  };

  // OPEN: "$&" in a configured SLD is expanded to the user's matched SLD.
  test.failing('a "$&" in secondLevelDomains is inserted literally', () => {
    const r = run({ ...base, secondLevelDomains: ['hotmail$&'] });
    // Observed today: "hotmailhotmail.xyz"
    expect(r && r.domain).toBe('hotmail$&.xyz');
  });

  // OPEN: "$'" is expanded to the text after the match (".xyz").
  test.failing("a \"$'\" in secondLevelDomains is inserted literally", () => {
    const r = run({ ...base, secondLevelDomains: ["hotmail$'"] });
    // Observed today: "hotmail.xyz.xyz"
    expect(r && r.domain).toBe("hotmail$'.xyz");
  });

  // OPEN: "$`" expands to "" (match is at index 0), so the library "suggests"
  // the exact domain the user typed.
  test.failing('a "$`" entry never yields a suggestion equal to the input', () => {
    const r = run({ ...base, secondLevelDomains: ['hotmail$`'] });
    // Observed today: { domain: "hotmail.xyz" } === the input domain
    expect(r && r.domain).not.toBe('hotmail.xyz');
  });

  test('"$$" collapses to "$" (documents current behaviour)', () => {
    const r = run({ ...base, secondLevelDomains: ['hotmail$$'] });
    expect(r && r.domain).toBe('hotmail$.xyz');
  });

  test('"$1" is literal for a string pattern (no capture groups)', () => {
    const r = run({ ...base, secondLevelDomains: ['hotmail$1'] });
    expect(r && r.domain).toBe('hotmail$1.xyz');
  });

  test('end-user "$" sequences in the SLD are a literal search string', () => {
    expect(run({ email: "u@hotmai$'.org" })).toEqual({
      address: 'u',
      domain: 'hotmail.org',
      full: 'u@hotmail.org',
    });
    expect(run({ email: 'u@hotm$&il.com' })).toBeUndefined();
  });

  test('the first occurrence replaced is always the SLD at index 0', () => {
    // The SLD is domain.split('.')[0], so its first occurrence is the prefix.
    const r = run({
      email: 'u@hotmial.hotmial.zz',
      domains: [],
      topLevelDomains: ['zz'],
    });
    expect(r && r.domain).toBe('hotmail.hotmial.zz');
  });
});

describe('RR-02 regression: TLD swap no longer builds a RegExp (<= 1.12.0 ReDoS)', () => {
  test('regex metacharacters in the TLD do not throw', () => {
    expect(() => run({ email: 'u@x.co)' })).not.toThrow();
    expect(() => run({ email: 'u@x.c(m' })).not.toThrow();
    expect(() => run({ email: 'u@x.c[m' })).not.toThrow();
  });

  test('the "a*a*" TLD payload that took 39ms/217ms/5s on 1.12.0 is instant', () => {
    // 1.12.0: new RegExp("a*a*" + "$") run against "aaa…a!.a*a*" → cubic.
    const email = 'u@' + 'a'.repeat(300) + '!.a*a*';
    expect(elapsedMs(() => run({ email }))).toBeLessThan(50);
  });
});

describe('RR-03: ReDoS / complexity of run() at and beyond MAX_INPUT_LENGTH', () => {
  const X = 320;
  const worst: Record<string, string> = {
    astral: 'a@' + '\u{1F600}'.repeat((X - 2) / 2),
    cjk: 'a@' + '中'.repeat(X - 2),
    spaces: 'a@' + ' '.repeat(X - 3) + 'x',
    percent: 'a@' + '%'.repeat(X - 2),
    percent20: 'a@' + '%20'.repeat(106),
    ats: '@'.repeat(X),
    dots: 'a@' + '.'.repeat(X - 2),
    longSld: 'a@' + 'gmail'.repeat(62) + '.com',
    longTld: 'a@x.' + 'c'.repeat(X - 4),
  };

  test.each(Object.keys(worst))('run() on 320-char "%s" input is fast', (k) => {
    expect(worst[k].length).toBeLessThanOrEqual(X);
    // Measured ~0.02-0.07 ms per call.
    expect(elapsedMs(() => run({ email: worst[k] }))).toBeLessThan(50);
  });

  test('inputs over the cap return undefined without work', () => {
    expect(run({ email: 'a@' + 'b'.repeat(315) + '.com' })).toBeUndefined();
  });
});

describe('RR-04: helpers reachable by deep import bypass the cap but stay linear', () => {
  const N = 1e6;

  test('encodeEmail on 1e6 astral chars (12e6 encoded) completes', () => {
    // Measured ~213 ms; linear in input.
    expect(elapsedMs(() => encodeEmail('\u{1F600}'.repeat(N)))).toBeLessThan(5000);
  });

  test('trim / fallback /^\\s\\s*/ / right() loop on 1e6 whitespace', () => {
    const ws = ' '.repeat(N);
    expect(elapsedMs(() => trim(ws + 'x'))).toBeLessThan(1000);
    expect(elapsedMs(() => (ws + 'x').replace(/^\s\s*/, ''))).toBeLessThan(1000);
    expect(
      elapsedMs(() => {
        let i = ws.length;
        while (/\s/.test(ws.charAt(--i)));
      })
    ).toBeLessThan(2000);
  });

  test('parseEmail with 5e5 "@" separators', () => {
    expect(elapsedMs(() => parseEmail('a' + '@a'.repeat(N / 2) + '.com'))).toBeLessThan(2000);
  });

  test('sift3 is O(min(n,m)) — 1e6 vs 1e6 chars', () => {
    // Measured ~30 ms.
    expect(elapsedMs(() => sift3Distance('a'.repeat(N), 'b'.repeat(N)))).toBeLessThan(3000);
  });

  test('sift3 cost is bounded by the shorter string', () => {
    const huge = 'x'.repeat(1e7);
    expect(elapsedMs(() => sift3Distance('xyz', huge))).toBeLessThan(50);
  });
});

describe('RR-05: findClosestDomain scales linearly with custom domain lists', () => {
  test('run() with 1e4-entry domains/SLD/TLD lists', () => {
    const doms = Array.from({ length: 1e4 }, (_, i) => 'd' + i + '.example');
    // Measured ~6.8 ms (1e5 → 64 ms, 1e6 → 677 ms).
    const ms = elapsedMs(() =>
      run({
        email: 'user@qwertyuiop.zz',
        domains: doms,
        secondLevelDomains: doms,
        topLevelDomains: doms,
      })
    );
    expect(ms).toBeLessThan(1000);
  });

  test('findClosestDomain returns early on an exact match', () => {
    const doms = ['gmail.com'].concat(Array(1e5).fill('x'.repeat(1000)));
    expect(
      elapsedMs(() =>
        findClosestDomain({
          domain: 'gmail.com',
          domains: doms,
          distanceFunction: sift3Distance,
          threshold: 2,
        })
      )
    ).toBeLessThan(20);
  });
});

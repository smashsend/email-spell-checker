/**
 * Seeded, dependency-free fuzz / hostile-input tests for run().
 * See docs/security/fuzz-input.md for the findings these tests back.
 *
 * Tests wrapped in `test.failing` document a STILL-OPEN issue: they pass
 * while the bug exists and will start failing (prompting removal of the
 * wrapper) once it is fixed.
 */
import { run, POPULAR_DOMAINS, POPULAR_SLDS, POPULAR_TLDS } from '../../src';
import type { MailSuggestion } from '../../src/lib/types';

// ---------- deterministic PRNG (mulberry32) ----------
function rng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const FRAGMENTS = [
  'a', 'john', 'gmail', 'gmial', 'yahoo', 'hotmial', 'outlook', 'icloud',
  'com', 'con', 'cmo', 'co', 'org', 'net', 'uk', 'co.uk', 'de',
  '@', '@@', '.', '..', '-', '_', '+', '%', '%41', '%zz', '%25', '\\',
  '"', "'", '<', '>', '<img src=x onerror=alert(1)>', '&', '&amp;', ';', '`',
  '{', '}', '|', '^', '[', ']', '(', ')', ' ', '\t', '\n', '\r\n', '\0',
  '__proto__', 'constructor', 'toString', 'prototype', 'hasOwnProperty',
  '$&', '$1', "$'", '$`', '*', '?', '‮', '​', '‍', '﻿',
  'а', 'ο', 'ı', 'İ', 'é', 'ß', 'ı', '𝕘', '😀', 'ﬁ',
  '\ud800', '\udc00', '\ud83d', 'xn--', 'xn--gmal-sva', 'ｇｍａｉｌ',
];

function randomString(r: () => number, maxParts: number): string {
  const n = Math.floor(r() * maxParts);
  let s = '';
  for (let i = 0; i < n; i++) {
    if (r() < 0.1) {
      s += String.fromCharCode(Math.floor(r() * 0x10000)); // any UTF-16 unit
    } else {
      s += FRAGMENTS[Math.floor(r() * FRAGMENTS.length)];
    }
  }
  return s;
}

// Characters encodeURI leaves alone, plus those encodeEmail restores.
const OUTPUT_CHARS = /^[A-Za-z0-9\-_.!~*'();/?:@&=+$,# %^`{|}]*$/;

function assertSane(email: string, out: MailSuggestion | undefined) {
  if (out === undefined) return;
  expect(typeof out.address).toBe('string');
  expect(typeof out.domain).toBe('string');
  expect(out.full).toBe(out.address + '@' + out.domain);
  expect(out.full.endsWith(out.domain)).toBe(true);
  // Output is ASCII-only: never raw <, >, ", \, control chars or non-ASCII.
  expect(OUTPUT_CHARS.test(out.full)).toBe(true);
  expect(out.domain.length).toBeGreaterThan(0);
  // domain must not contain '@' (so `full` has an unambiguous split point).
  expect(out.domain.includes('@')).toBe(false);
  expect(email.length).toBeLessThanOrEqual(320);
}

function timed<T>(fn: () => T): { value: T; ms: number } {
  const t = performance.now();
  const value = fn();
  return { value, ms: performance.now() - t };
}

describe('fuzz: string emails with default options', () => {
  test('5000 seeded random inputs: no throw, <50ms, sane output', () => {
    const r = rng(0xc0ffee);
    // warm-up so JIT/first-call cost does not count
    for (let i = 0; i < 50; i++) run({ email: 'a@gmial.con' });
    let maxMs = 0;
    let suggestions = 0;
    for (let i = 0; i < 5000; i++) {
      const email = randomString(r, 1 + (i % 40));
      const { value, ms } = timed(() => run({ email }));
      maxMs = Math.max(maxMs, ms);
      assertSane(email, value);
      if (value) suggestions++;
    }
    expect(maxMs).toBeLessThan(50);
    expect(suggestions).toBeGreaterThan(0); // generator actually reaches the suggest path
  });

  test('3000 structured user@domain inputs near real domains', () => {
    const r = rng(1337);
    const pick = <T>(a: T[]) => a[Math.floor(r() * a.length)];
    let maxMs = 0;
    for (let i = 0; i < 3000; i++) {
      const sld = pick(POPULAR_SLDS) + (r() < 0.5 ? randomString(r, 2) : '');
      const tld = pick(POPULAR_TLDS) + (r() < 0.5 ? randomString(r, 2) : '');
      const email = `${randomString(r, 4)}@${sld}.${tld}`;
      const { value, ms } = timed(() => run({ email }));
      maxMs = Math.max(maxMs, ms);
      assertSane(email, value);
    }
    expect(maxMs).toBeLessThan(50);
  });

  test('very long inputs (cap at 320) return undefined fast', () => {
    for (const len of [321, 1000, 100_000, 5_000_000]) {
      const email = 'a'.repeat(len - 14) + '@gmail.con' + 'x'.repeat(4);
      const { value, ms } = timed(() => run({ email }));
      expect(value).toBeUndefined();
      expect(ms).toBeLessThan(50);
    }
  });

  test('worst-case in-cap inputs stay fast (320 chars, expansion by encodeURI)', () => {
    const cases = [
      'a@' + 'é'.repeat(318), // each char -> 6 chars after encodeURI
      'a@' + '😀'.repeat(159), // 4 bytes -> 12 chars
      'İ'.repeat(160) + '@gmail.con', // toLowerCase expands
      'a@' + 'gmail.'.repeat(53),
      'a@' + '.'.repeat(318),
      '@'.repeat(320),
      ('a@').repeat(160),
      'a@' + 'm'.repeat(318),
    ];
    for (const email of cases) {
      const { value, ms } = timed(() => run({ email }));
      assertSane(email, value);
      expect(ms).toBeLessThan(50);
    }
  });

  test('lone surrogates and malformed unicode never throw', () => {
    const bad = ['\ud800', '\udc00', 'a\ud800@gmail.con', 'a@gmail\udfff.con', '\udc00\ud800@x.y', 'a@gmail.con\ud83d'];
    for (const email of bad) {
      expect(() => run({ email })).not.toThrow();
      expect(run({ email })).toBeUndefined();
    }
  });
});

describe('fuzz: hostile options', () => {
  test('non-string email values throw a plain Error (never hang / return)', () => {
    const bad: unknown[] = [
      undefined, null, 0, 1, NaN, true, [], ['a@gmail.con'], {}, Symbol('x'),
      () => 'a@gmail.con', new String('a@gmail.con'),
      { toString: () => 'a@gmail.con', length: 3 },
      { length: 1e9, toString() { return 'x'.repeat(10); } },
    ];
    for (const email of bad) {
      expect(() => run({ email: email as string })).toThrow(Error);
    }
  });

  test('email getter is read exactly once per run', () => {
    let reads = 0;
    const opts = {
      get email() {
        reads++;
        return 'a@gmail.con';
      },
    };
    expect(run(opts)?.full).toBe('a@gmail.com');
    expect(reads).toBe(1);
  });

  test('getter that flips type between reads cannot bypass validation', () => {
    let n = 0;
    const opts = {
      get email(): string {
        return (n++ === 0 ? 'a@gmail.con' : { length: 1 }) as string;
      },
    };
    expect(() => run(opts)).not.toThrow();
  });

  test('__proto__ / constructor as domains, lists and email parts', () => {
    const evil = ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'prototype'];
    for (const w of evil) {
      expect(() => run({ email: `a@${w}.${w}` })).not.toThrow();
      expect(() => run({ email: `${w}@${w}` })).not.toThrow();
      expect(() => run({ email: `a@gmail.${w}` })).not.toThrow();
      expect(() =>
        run({ email: 'a@gmial.con', domains: [w], secondLevelDomains: [w], topLevelDomains: [w] })
      ).not.toThrow();
    }
    // own "__proto__" key as produced by JSON.parse must not pollute anything
    const parsed = JSON.parse('{"email":"a@gmial.con","__proto__":{"polluted":1}}');
    run(parsed);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  test('non-array / non-function options are rejected with Error, not hangs', () => {
    const junk: unknown[] = ['x', 1, {}, true, { length: 1e12 }];
    for (const j of junk) {
      expect(() => run({ email: 'a@gmail.con', domains: j as string[] })).toThrow(Error);
      expect(() => run({ email: 'a@gmail.con', topLevelDomains: j as string[] })).toThrow(Error);
      expect(() => run({ email: 'a@gmail.con', secondLevelDomains: j as string[] })).toThrow(Error);
      expect(() => run({ email: 'a@gmail.con', distanceFunction: j as never })).toThrow(Error);
    }
  });

  test('1000 seeded random option bags: only ever returns or throws Error', () => {
    const r = rng(99);
    const vals = (): unknown => {
      const k = Math.floor(r() * 8);
      return [undefined, null, 0, -1, NaN, Infinity, 'x', ['gmail.com', '', 'a@b', '__proto__']][k];
    };
    for (let i = 0; i < 1000; i++) {
      const opts: Record<string, unknown> = { email: randomString(r, 10) + '@gmial.con' };
      for (const key of ['domains', 'topLevelDomains', 'secondLevelDomains', 'domainThreshold', 'secondLevelThreshold', 'topLevelThreshold']) {
        if (r() < 0.4) opts[key] = vals();
      }
      try {
        const out = timed(() => run(opts as never));
        expect(out.ms).toBeLessThan(50);
        assertSane(opts.email as string, out.value);
      } catch (e) {
        expect(e).toBeInstanceOf(Error);
      }
    }
  });

  test('NaN / negative / Infinity thresholds do not throw or hang', () => {
    for (const t of [NaN, -1, Infinity, -Infinity, 1e308]) {
      const { value, ms } = timed(() =>
        run({ email: 'a@gmial.con', domainThreshold: t, secondLevelThreshold: t, topLevelThreshold: t })
      );
      expect(ms).toBeLessThan(50);
      assertSane('a@gmial.con', value);
    }
  });

  test('custom lists with hostile entries (empty, huge, special chars) are safe', () => {
    const lists = ['', '$&', '$1', '.', 'a'.repeat(5000), '\ud800', '<>"', 'x\u0000y'];
    const out = timed(() =>
      run({ email: 'a@gmial.con', domains: lists, secondLevelDomains: lists, topLevelDomains: lists })
    );
    expect(out.ms).toBeLessThan(50);
  });
});

describe('callbacks', () => {
  test('suggested / empty callbacks fire exactly once with the returned value', () => {
    const suggested = jest.fn();
    const empty = jest.fn();
    const out = run({ email: 'a@gmail.con', suggested, empty });
    expect(suggested).toHaveBeenCalledTimes(1);
    expect(suggested).toHaveBeenCalledWith(out);
    expect(empty).not.toHaveBeenCalled();
    run({ email: 'a@gmail.com', suggested, empty });
    expect(empty).toHaveBeenCalledTimes(1);
  });

  test('a throwing callback propagates to the caller (by design, documented)', () => {
    expect(() =>
      run({ email: 'a@gmail.con', suggested: () => { throw new Error('boom'); } })
    ).toThrow('boom');
    expect(() =>
      run({ email: 'a@gmail.com', empty: () => { throw new Error('boom'); } })
    ).toThrow('boom');
  });

  test('a throwing distanceFunction propagates', () => {
    expect(() =>
      run({ email: 'a@gmail.con', distanceFunction: () => { throw new Error('d'); } })
    ).toThrow('d');
  });

  test('a NaN-returning distanceFunction yields no suggestion, no hang', () => {
    expect(run({ email: 'a@gmial.con', distanceFunction: () => NaN })).toBeUndefined();
  });
});

describe('homographs / invisible characters', () => {
  test('library never produces a lookalike domain: suggestions come from ASCII lists', () => {
    const homo = [
      'a@gmаil.con', // Cyrillic а
      'a@gmail.cоm', // Cyrillic о
      'a@gmail​.con', // zero width space
      'a@g‍mail.con', // ZWJ
      'a@ｇｍａｉｌ.ｃｏｍ', // fullwidth
      'a@gmail.com‮', // RTL override
      'a@‮gmail.con',
      'a@gmail.ᴄom',
    ];
    for (const email of homo) {
      const out = run({ email });
      if (out) {
        // whatever comes back, it is pure ASCII; non-ASCII is percent-encoded
        expect(/^[\x21-\x7e ]*$/.test(out.full)).toBe(true);
        expect(out.full.includes('‮')).toBe(false);
      }
    }
  });

  test('a legit domain is never rewritten into a different, valid popular domain via homoglyphs', () => {
    // Cyrillic-а gmail is NOT turned into ASCII gmail.com (no confusable folding)
    expect(run({ email: 'a@gmаil.com' })).toBeUndefined();
  });

  test('known domains and exact matches are left alone', () => {
    for (const d of POPULAR_DOMAINS.slice(0, 50)) {
      expect(run({ email: `a@${d}` })).toBeUndefined();
    }
  });
});

describe('output reflection: which characters reach `full`', () => {
  test('HTML-significant < > " and backslash are percent-encoded', () => {
    const out = run({ email: '"<img src=x onerror=alert(1)>"@gmail.con' })!;
    expect(out.full).toBe('%22%3Cimg src=x onerror=alert(1)%3E%22@gmail.com');
    for (const ch of ['<', '>', '"', '\\', '[', ']']) {
      const o = run({ email: `a${ch}b@gmail.con` })!;
      expect(o.full.includes(ch)).toBe(false);
    }
  });

  test("' & ` ( ) ; = space and { | } ^ % PASS THROUGH un-escaped (callers must escape)", () => {
    const o = run({ email: "x'&`();={|}^%y@gmail.con" })!;
    expect(o.address).toBe("x'&`();={|}^%y");
  });

  test('observed address charset over 4000 fuzz inputs is within the documented table', () => {
    const r = rng(2024);
    const seen = new Set<string>();
    for (let i = 0; i < 4000; i++) {
      const out = run({ email: randomString(r, 12) + '@gmial.con' });
      if (out) for (const c of out.address) seen.add(c);
    }
    for (const c of seen) expect(OUTPUT_CHARS.test(c)).toBe(true);
    expect(seen.has('<')).toBe(false);
    expect(seen.has('"')).toBe(false);
  });

  // ---- OPEN ISSUES (documented as FZ-xx in docs/security/fuzz-input.md) ----

  // FZ-02: non-ASCII local part is returned percent-encoded and lower-cased,
  // so the suggestion shown to the user is a corrupted copy of what they typed.
  test.failing('FZ-02: unicode local part is preserved in suggestion', () => {
    expect(run({ email: 'josé@gmial.com' })?.full).toBe('josé@gmail.com');
  });

  // FZ-03: domain part can contain %XX from the input (not only [a-z0-9.-]).
  test.failing('FZ-03: suggested domain only contains [a-z0-9.-]', () => {
    const out = run({ email: 'a@‮gmial.con' });
    expect(out === undefined || /^[a-z0-9.-]+$/.test(out.domain)).toBe(true);
  });

  // FZ-04: 0 thresholds are replaced by defaults via `||`.
  test.failing('FZ-04: topLevelThreshold: 0 means exact match only', () => {
    const out = run({ email: 'a@gmail.con', topLevelThreshold: 0, domainThreshold: 0, secondLevelThreshold: 0 });
    expect(out).toBeUndefined();
  });

  // FZ-05: run(null/undefined) leaks a raw TypeError, not the validation Error.
  test.failing('FZ-05: run(null) fails with the library validation message', () => {
    expect(() => run(null as never)).toThrow(/must be/);
  });

  // FZ-06: replacement strings from custom lists are interpreted ($&).
  test.failing('FZ-06: "$&" in a custom SLD is inserted literally', () => {
    const out = run({
      email: 'a@yaho.com',
      secondLevelDomains: ['yahoo$&'],
      topLevelDomains: ['com'],
      domains: [],
      secondLevelThreshold: 5,
    });
    expect(out?.domain).toBe('yahoo$&.com');
  });
});

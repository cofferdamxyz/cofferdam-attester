// Copyright (c) 2026 Cofferdam Inc
// SPDX-License-Identifier: Apache-2.0

/**
 * The pepper's evaluation (workspace decision 0080, P1; build order step 3).
 * `fixtures/pepperVector.json` is the crossing vector (review of 2026-11-22,
 * L8): cofferdam-app's Rust client takes both answers in it
 * (`modules/zk-prover/rust/testdata/pepper-vector.json`, the same bytes). Its
 * key is a test scalar that has never salted a passport.
 */

import { babyjubjub } from '@noble/curves/misc.js';
import { bn254 } from '@taceo/poseidon2';
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import vector from './fixtures/pepperVector.json';
import { SUBGROUP_ORDER, evaluatePepper, loadPepperKey, pepperKeyHash, type PepperAnswer } from '../src/pepper.js';

vi.mock('cloudflare:workers', () => ({
  WorkerEntrypoint: class {
    constructor(
      readonly ctx: unknown,
      readonly env: unknown,
    ) {}
  },
}));
const { default: CofferdamAttester } = await import('../src/index.js');

const Point = babyjubjub.Point;
const P = Point.Fp.ORDER;
const G = Point.fromAffine({
  x: 5299619240641551281634865583518297030282874472190772894086521144482721001553n,
  y: 16950150798460657717958625567821834550301663161624707787222815936182638968203n,
});
const key = loadPepperKey(vector.sk, vector.key_hash);
const point = (p: { x: string; y: string }) => Point.fromAffine({ x: BigInt(p.x), y: BigInt(p.y) });
const wire = (p: InstanceType<typeof Point>) => ({ x: `0x${p.toAffine().x.toString(16)}`, y: `0x${p.toAffine().y.toString(16)}` });
const code = (fn: () => unknown): string => {
  try {
    fn();
  } catch (e) {
    return (e as { code: string }).code;
  }
  return 'ok';
};

const messageOf = (fn: () => unknown): string => {
  try {
    fn();
  } catch (e) {
    return (e as Error).message;
  }
  return 'ok: nothing thrown';
};

/** The verifier's side, as `oprf-nr` and the Rust client check it. */
function verifies(answer: PepperAnswer, query: { x: string; y: string }): boolean {
  const [A, B, C] = [point(answer.pk), point(query), point(answer.response_blinded)];
  const e = BigInt(answer.dlog_e) % SUBGROUP_ORDER;
  const s = BigInt(answer.dlog_s);
  const R1 = G.multiplyUnsafe(s).subtract(A.multiplyUnsafe(e)).toAffine();
  const R2 = B.multiplyUnsafe(s).subtract(C.multiplyUnsafe(e)).toAffine();
  const ds = [...new TextEncoder().encode('DLOG Equality Proof')].reduce((n, b) => (n << 8n) | BigInt(b), 0n);
  const [a, b, c, d] = [A.toAffine(), B.toAffine(), C.toAffine(), G.toAffine()];
  const state = [ds, a.x, a.y, b.x, b.y, c.x, c.y, d.x, d.y, R1.x, R1.y, R2.x, R2.y, 0n, 0n, 0n];
  return bn254.t16.permutation(state)[1] === BigInt(answer.dlog_e);
}

describe('the crossing vector', () => {
  it('holds answers of two implementations that both verify', () => {
    expect(verifies(vector.evaluator_answer, vector.blinded_query)).toBe(true);
    expect(verifies(vector.attester_answer, vector.blinded_query)).toBe(true);
    // The check can fail: a changed scalar does.
    const bad = { ...vector.evaluator_answer, dlog_s: '0x1' };
    expect(verifies(bad, vector.blinded_query)).toBe(false);
  });

  it('is what this code answers: the same point as the evaluator, under a proof that verifies', () => {
    const answer = evaluatePepper(key, vector.blinded_query);
    expect(answer.pk).toEqual(vector.evaluator_answer.pk);
    expect(answer.response_blinded).toEqual(vector.evaluator_answer.response_blinded);
    expect(verifies(answer, vector.blinded_query)).toBe(true);
  });

  it('draws a fresh nonce for every proof', () => {
    const answers = Array.from({ length: 4 }, () => evaluatePepper(key, vector.blinded_query));
    expect(new Set(answers.map((a) => a.dlog_e)).size).toBe(4);
    expect(new Set(answers.map((a) => a.dlog_s)).size).toBe(4);
    expect(new Set(answers.map((a) => a.response_blinded.x)).size).toBe(1);
  });

  it('draws 384 random bits for a nonce, so its reduction has no bias to recover the key from', () => {
    const asked: number[] = [];
    const real = crypto.getRandomValues.bind(crypto);
    const spy = vi.spyOn(crypto, 'getRandomValues').mockImplementation(((a: Uint8Array) => {
      asked.push(a.length);
      return real(a as never);
    }) as never);
    try {
      evaluatePepper(key, vector.blinded_query);
    } finally {
      spy.mockRestore();
    }
    expect(asked).toEqual([48]);
  });

  it('uses every one of those bits', () => {
    const run = (fill: (a: Uint8Array) => void) => {
      const spy = vi.spyOn(crypto, 'getRandomValues').mockImplementation(((a: Uint8Array) => (fill(a), a)) as never);
      try {
        return evaluatePepper(key, vector.blinded_query).dlog_s;
      } finally {
        spy.mockRestore();
      }
    };
    const first = run((a) => a.fill(0).set([1], 0));
    const last = run((a) => a.fill(0).set([1], 47));
    const both = run((a) => (a.fill(0).set([1], 0), a.set([1], 47)));
    expect(new Set([first, last, both]).size).toBe(3);
  });
});

describe('the subgroup order', () => {
  it('is prime and takes the generator to the identity', () => {
    const modpow = (b: bigint, e: bigint, m: bigint) => {
      let r = 1n;
      for (b %= m; e > 0n; e >>= 1n, b = (b * b) % m) if (e & 1n) r = (r * b) % m;
      return r;
    };
    for (const base of [2n, 3n, 5n, 7n, 11n]) expect(modpow(base, SUBGROUP_ORDER - 1n, SUBGROUP_ORDER)).toBe(1n);
    expect(G.multiplyUnsafe(SUBGROUP_ORDER - 1n).add(G).is0()).toBe(true);
  });
});

describe('the key', () => {
  it('is named as the adapter names it', () => {
    // The throwaway key's public half and the hash the 2026-11-27 fork bind pinned.
    expect(
      pepperKeyHash({
        x: 0x180a089598c359e76dec0a3bb3815c512f63be1ddc99e561b1345794badb04c1n,
        y: 0x8e66325221e5bfff06c67b765d7083b470fde94e0278a97645ba41adb2c2897n,
      }),
    ).toBe('0x1d83bebe5a5883f6287f44c8f1d8c7c88cd8905e64b0146cf81fe531dd6af00f');
  });

  it('is refused when unset, malformed, out of range or not the pinned one', () => {
    const hash = vector.key_hash;
    expect(code(() => loadPepperKey(undefined, hash))).toBe('PEPPER_NOT_CONFIGURED');
    expect(code(() => loadPepperKey('', hash))).toBe('PEPPER_NOT_CONFIGURED');
    expect(code(() => loadPepperKey(vector.sk, undefined))).toBe('PEPPER_NOT_CONFIGURED');
    expect(code(() => loadPepperKey('0x12', hash))).toBe('BAD_PEPPER_KEY');
    expect(code(() => loadPepperKey(vector.sk, '0x12'))).toBe('BAD_PEPPER_KEY');
    const scalar = (n: bigint) => `0x${n.toString(16).padStart(64, '0')}`;
    for (const sk of [0n, SUBGROUP_ORDER, SUBGROUP_ORDER + BigInt(vector.sk), 2n ** 256n - 1n]) {
      expect(code(() => loadPepperKey(scalar(sk), hash))).toBe('BAD_PEPPER_KEY');
    }
    expect(code(() => loadPepperKey(scalar(BigInt(vector.sk) + 1n), hash))).toBe('PEPPER_KEY_MISMATCH');
    expect(code(() => loadPepperKey(vector.sk, hash.toUpperCase().replace('0X', '0x')))).toBe('ok');
  });

  it('is in no error, in hex or decimal', () => {
    // One secret per refusal that holds one: out of range, malformed, not the pinned key.
    const other = `0x0${'1b2c3d4e5f6'.repeat(6).slice(0, 63)}`;
    const seen = [
      [`0x${'ab'.repeat(32)}`, vector.key_hash],
      [`0x${'ab'.repeat(29)}`, vector.key_hash],
      [other, vector.key_hash],
    ].map(([secret, hash]) => {
      const text = messageOf(() => loadPepperKey(secret, hash));
      expect(text).not.toContain(secret!.slice(2, 20));
      expect(text).not.toContain(BigInt(secret!).toString().slice(0, 16));
      expect(text).not.toContain(BigInt(secret!).toString(16).slice(0, 16));
      return text.split(':')[0];
    });
    expect(seen).toEqual(['BAD_PEPPER_KEY', 'BAD_PEPPER_KEY', 'PEPPER_KEY_MISMATCH']);
  });
});

describe('the blinded query', () => {
  const refused = (q: unknown) => code(() => evaluatePepper(key, q));
  // (0, -1) has order 2.
  const order2 = Point.fromAffine({ x: 0n, y: P - 1n });

  it('is refused off the curve, unreduced, or not two hex coordinates', () => {
    const q = vector.blinded_query;
    for (const bad of [
      undefined,
      null,
      'x',
      {},
      { x: q.x },
      { x: 1, y: 2 },
      { x: q.x.slice(2), y: q.y },
      { x: q.x, y: `0x${'f'.repeat(65)}` },
      { x: '0x1', y: '0x2' },
      { x: q.y, y: q.x },
      { x: `0x${(BigInt(q.x) + P).toString(16)}`, y: q.y },
      { x: `0x${P.toString(16)}`, y: '0x1' },
    ]) {
      expect(refused(bad)).toBe('BAD_BLINDED_QUERY');
    }
  });

  it('is refused at the identity and outside the prime-order subgroup', () => {
    expect(refused({ x: '0x0', y: '0x1' })).toBe('BAD_BLINDED_QUERY');
    expect(order2.add(order2).is0()).toBe(true);
    expect(refused(wire(order2))).toBe('BAD_BLINDED_QUERY');
    // A good point plus a small-order one: on the curve, and it would leak the key's parity.
    expect(refused(wire(point(vector.blinded_query).add(order2)))).toBe('BAD_BLINDED_QUERY');
    expect(refused(vector.blinded_query)).toBe('ok');
  });

  it('is told off the curve from outside the subgroup, and no error quotes it', () => {
    const off = { x: vector.blinded_query.y, y: vector.blinded_query.x };
    expect(messageOf(() => evaluatePepper(key, off))).toContain('not a point of the curve');
    const outside = wire(point(vector.blinded_query).add(order2));
    expect(messageOf(() => evaluatePepper(key, outside))).toContain('not in the prime-order subgroup');
    const unreduced = { x: `0x${(BigInt(vector.blinded_query.x) + P).toString(16)}`, y: vector.blinded_query.y };
    for (const q of [off, outside, unreduced, { x: 'not-hex-9f3a', y: '0x1' }]) {
      const text = messageOf(() => evaluatePepper(key, q));
      expect(text).toContain('BAD_BLINDED_QUERY');
      for (const v of [q.x, q.y].filter((c) => c.length > 4)) {
        expect(text).not.toContain(v.slice(2, 14));
        if (v.startsWith('0x')) expect(text).not.toContain(BigInt(v).toString().slice(0, 12));
      }
    }
  });
});

describe('the RPC', () => {
  let log: MockInstance;
  beforeEach(() => {
    log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
  });
  afterEach(() => log.mockRestore());
  const worker = (env: object) => new CofferdamAttester({} as never, { ENVIRONMENT: 'development', ...env } as never);
  const on = { PEPPER_KEY: vector.sk, PEPPER_KEY_HASH: vector.key_hash };

  it('answers, and logs the count alone', async () => {
    const answer = await worker(on).evaluatePepper({ blindedQuery: vector.blinded_query });
    expect(verifies(answer, vector.blinded_query)).toBe(true);
    expect(log.mock.calls.map(([line]) => JSON.parse(line as string))).toEqual([
      { kind: 'attester.evaluatePepper', environment: 'development', outcome: 'answered' },
    ]);
  });

  it('is off without its key, and a refusal logs its code alone', async () => {
    await expect(worker({}).evaluatePepper({ blindedQuery: vector.blinded_query })).rejects.toMatchObject({
      code: 'PEPPER_NOT_CONFIGURED',
    });
    await expect(worker(on).evaluatePepper({ blindedQuery: { x: '0x1', y: '0x2' } })).rejects.toMatchObject({
      code: 'BAD_BLINDED_QUERY',
    });
    await expect(worker(on).evaluatePepper(undefined as never)).rejects.toMatchObject({ code: 'BAD_BLINDED_QUERY' });
    expect(log.mock.calls.map(([line]) => JSON.parse(line as string).outcome)).toEqual([
      'PEPPER_NOT_CONFIGURED',
      'BAD_BLINDED_QUERY',
      'BAD_BLINDED_QUERY',
    ]);
    for (const [line] of log.mock.calls) expect(Object.keys(JSON.parse(line as string))).toHaveLength(3);
  });

  it('replaces an unexpected error, whose message could quote a value', async () => {
    const spy = vi.spyOn(crypto, 'getRandomValues').mockImplementation(() => {
      throw new Error('boom 0xdeadbeef');
    });
    try {
      const err = await worker(on)
        .evaluatePepper({ blindedQuery: vector.blinded_query })
        .then(
          () => null,
          (e: Error) => e,
        );
      expect(err).toMatchObject({ code: 'PEPPER_FAILED', retryable: true });
      expect(`${err?.message}${err?.stack}`).not.toContain('deadbeef');
    } finally {
      spy.mockRestore();
    }
    expect(log.mock.calls.map(([line]) => JSON.parse(line as string).outcome)).toEqual(['PEPPER_FAILED']);
  });

  it('never reads the bind key or the ceremony key', async () => {
    const env = new Proxy(on as Record<string, unknown>, {
      get(target, name) {
        if (name === 'ATTESTER_PRIVATE_KEY' || name === 'CEREMONY_ATTESTER_PRIVATE_KEY') throw new Error(`read ${name}`);
        return target[name as string];
      },
    });
    const w = new CofferdamAttester({} as never, env as never);
    await expect(w.evaluatePepper({ blindedQuery: vector.blinded_query })).resolves.toBeTruthy();
  });
});

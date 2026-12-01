// Copyright (c) 2026 Cofferdam Inc
// SPDX-License-Identifier: Apache-2.0

/**
 * The pepper: the OPRF evaluation that salts a passport's identifier under
 * Cofferdam's key (workspace decision 0080, P1 and build order step 3).
 *
 * The phone blinds its passport's private nullifier and sends one point of
 * BabyJubJub. This answers `sk · point` with a Chaum-Pedersen proof that the
 * same `sk` made the public key, in TACEO's construction (`oprf-nr` v1.0.0,
 * MIT), which ZKPassport's circuits verify. The evaluator learns nothing of the
 * passport: the point is uniformly blinded, and neither it nor the answer is
 * ever logged.
 *
 * Nothing here is ZKPassport's code (G8): the curve is noble's, the Poseidon2
 * permutation TACEO's (both MIT), the arithmetic ours. The proof scalar
 * arithmetic is not `@taceo/oprf-core`'s, which takes a wrong subgroup order
 * under noble 2.4.0 (0.4.0 divides by the cofactor an order that is already
 * the subgroup's).
 */

import { babyjubjub } from '@noble/curves/misc.js';
import { bn254 } from '@taceo/poseidon2';
import type { Hex } from 'viem';
import { AttesterError, badRequest } from './bind.js';

type Affine = { x: bigint; y: bigint };
type Point = InstanceType<typeof babyjubjub.Point>;

/** A point as it travels: 0x hex coordinates. */
export interface WirePoint {
  readonly x: string;
  readonly y: string;
}

/**
 * The answer in the shape the phone's Rust client reads
 * (`cofferdam-app/modules/zk-prover/rust/src/oprf.rs`, `finish`).
 */
export interface PepperAnswer {
  readonly pk: WirePoint;
  readonly response_blinded: WirePoint;
  readonly dlog_e: string;
  readonly dlog_s: string;
}

export interface PepperKey {
  readonly sk: bigint;
  readonly pk: Affine;
  readonly keyHash: Hex;
}

/** The field BabyJubJub is defined over: BN254's scalar field. */
const P = babyjubjub.Point.Fp.ORDER;

/** The generator of the prime-order subgroup the circuits use (`oprf-nr`, `Base8`). */
const G = babyjubjub.Point.fromAffine({
  x: 5299619240641551281634865583518297030282874472190772894086521144482721001553n,
  y: 16950150798460657717958625567821834550301663161624707787222815936182638968203n,
});

/**
 * The prime subgroup order, written out rather than read from the curve
 * library: noble has changed what its constant means between versions, and a
 * subgroup check on the wrong order passes a point that leaks the key modulo 8
 * (review of 2026-11-22, L6). The tests hold it: prime, and the generator's
 * order. `loadPepperKey` checks it on the public key too, which catches any
 * wrong value but a multiple of the order.
 */
export const SUBGROUP_ORDER = 2736030358979909402780800718157159386076813972158567259200215660948447373041n;

/** Whether `SUBGROUP_ORDER · p` is the identity, without the library's own order (it refuses a scalar of `n` or more). */
function inSubgroup(p: Point): boolean {
  return p
    .multiplyUnsafe(SUBGROUP_ORDER - 1n)
    .add(p)
    .is0();
}

const modL = (v: bigint): bigint => ((v % SUBGROUP_ORDER) + SUBGROUP_ORDER) % SUBGROUP_ORDER;
const hex = (v: bigint): string => `0x${v.toString(16)}`;
const COORDINATE = /^0x[0-9a-fA-F]{1,64}$/;

/** TACEO's domain separator of the proof's challenge, as a big-endian integer. */
const DLOG_DS = [...new TextEncoder().encode('DLOG Equality Proof')].reduce((n, b) => (n << 8n) | BigInt(b), 0n);

/** The challenge of the proof that `A = x·D` and `C = x·B`: Poseidon2 over sixteen elements, the second one out. */
function challenge(a: Affine, b: Affine, c: Affine, d: Affine, r1: Affine, r2: Affine): bigint {
  const state = [DLOG_DS, a.x, a.y, b.x, b.y, c.x, c.y, d.x, d.y, r1.x, r1.y, r2.x, r2.y, 0n, 0n, 0n];
  return bn254.t16.permutation(state)[1]!;
}

/**
 * The key's name on chain: Poseidon2(pk.x, pk.y) as Barretenberg and Noir hash
 * two field elements (a sponge of rate 3 whose capacity starts at the length
 * shifted 64 bits), what `CofferdamZKPassportPepperAdapter` pins as `OPRF_KEY_HASH`.
 */
export function pepperKeyHash(pk: Affine): Hex {
  const out = bn254.t4.permutation([pk.x, pk.y, 0n, 2n << 64n])[0]!;
  return `0x${out.toString(16).padStart(64, '0')}`;
}

/** A fresh scalar of the subgroup, never zero: 384 random bits, so the reduction's bias is negligible. */
function randomScalar(): bigint {
  for (;;) {
    let n = 0n;
    for (const b of crypto.getRandomValues(new Uint8Array(48))) n = (n << 8n) | BigInt(b);
    const k = modL(n);
    if (k !== 0n) return k;
  }
}

/**
 * The generation's key from its secret, refused unless it is the one the
 * deployment pins: a key under another hash would salt every passport into
 * identifiers no adapter accepts. An error never carries a byte of the secret.
 */
export function loadPepperKey(secret: string | undefined, pinnedHash: string | undefined): PepperKey {
  if (!secret || !pinnedHash) {
    throw new AttesterError('PEPPER_NOT_CONFIGURED', 'the pepper key or its pinned hash is not set');
  }
  if (!/^0x[0-9a-fA-F]{64}$/.test(pinnedHash)) {
    throw new AttesterError('BAD_PEPPER_KEY', 'PEPPER_KEY_HASH var is malformed (expected 0x + 64 hex chars)');
  }
  if (!/^0x[0-9a-fA-F]{64}$/.test(secret)) {
    throw new AttesterError('BAD_PEPPER_KEY', 'PEPPER_KEY secret is malformed (expected 0x + 64 hex chars)');
  }
  const sk = BigInt(secret);
  if (sk <= 0n || sk >= SUBGROUP_ORDER) {
    throw new AttesterError('BAD_PEPPER_KEY', 'PEPPER_KEY secret is not a scalar of the subgroup');
  }
  const point = G.multiply(sk);
  // The circuits leave this to whoever fixes the key (review of 2026-11-22, L7).
  if (point.is0() || !inSubgroup(point)) {
    throw new AttesterError('BAD_PEPPER_KEY', 'the public key is not in the prime-order subgroup');
  }
  const pk = point.toAffine();
  const keyHash = pepperKeyHash(pk);
  if (keyHash !== pinnedHash.toLowerCase()) {
    throw new AttesterError('PEPPER_KEY_MISMATCH', 'PEPPER_KEY secret is not the key PEPPER_KEY_HASH pins');
  }
  return { sk, pk, keyHash };
}

/** The blinded query: on the curve, not the identity, in the prime-order subgroup. An error never quotes it. */
function parseBlindedQuery(v: unknown): Point {
  const q = v as Partial<WirePoint> | null | undefined;
  if (typeof q?.x !== 'string' || typeof q.y !== 'string' || !COORDINATE.test(q.x) || !COORDINATE.test(q.y)) {
    badRequest('BAD_BLINDED_QUERY', 'blindedQuery must be { x, y } as 0x hex');
  }
  const x = BigInt(q.x as string);
  const y = BigInt(q.y as string);
  // No silent reduction: one point has one encoding.
  if (x >= P || y >= P) badRequest('BAD_BLINDED_QUERY', 'blindedQuery is not below the field modulus');
  let p: Point;
  try {
    p = babyjubjub.Point.fromAffine({ x, y });
    p.assertValidity();
  } catch {
    badRequest('BAD_BLINDED_QUERY', 'blindedQuery is not a point of the curve');
  }
  if (p.is0() || !inSubgroup(p)) {
    badRequest('BAD_BLINDED_QUERY', 'blindedQuery is not in the prime-order subgroup');
  }
  return p;
}

/** Evaluates the OPRF on one blinded query, with its proof under a fresh nonce. */
export function evaluatePepper(key: PepperKey, blindedQuery: unknown): PepperAnswer {
  const B = parseBlindedQuery(blindedQuery);
  const b = B.toAffine();
  const c = B.multiply(key.sk).toAffine();
  const k = randomScalar();
  const e = challenge(key.pk, b, c, G.toAffine(), G.multiply(k).toAffine(), B.multiply(k).toAffine());
  return {
    pk: { x: hex(key.pk.x), y: hex(key.pk.y) },
    response_blinded: { x: hex(c.x), y: hex(c.y) },
    dlog_e: hex(e),
    dlog_s: hex(modL(k + modL(e) * key.sk)),
  };
}

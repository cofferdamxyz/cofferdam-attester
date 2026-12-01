// Copyright (c) 2026 Cofferdam Inc
// SPDX-License-Identifier: Apache-2.0

/**
 * Public RPC contract for the Cofferdam attester Worker: the Self bind
 * co-sign (`signBind`), the passkey ceremony co-sign (`signCeremony`) and the
 * pepper's evaluation (`evaluatePepper`).
 *
 * This file is the source of truth for the wire shape consumers see over a
 * Cloudflare service binding. `cofferdam-api/src/services/attester.ts` keeps
 * a byte-compatible copy; update both in the same change.
 *
 * Why decimal strings for bigints? Workers RPC serialises arguments via
 * structuredClone, which supports BigInt only when both Workers run the same
 * runtime version. Decimal strings keep the wire format runtime-agnostic and
 * readable in `wrangler tail`.
 */

import type { Hex } from 'viem';

/** Request payload for `signBind`. */
export interface SignBindRequest {
  /**
   * Target `NullifierRegistry` address. Must equal the attester's pinned
   * `NULLIFIER_REGISTRY_ADDRESS`, otherwise `REGISTRY_NOT_ALLOWED`.
   */
  readonly registry: Hex;

  /** Account being bound; must be the user id embedded in `userContextData`. */
  readonly account: Hex;

  /**
   * The 21 public signals of the `vc_and_disclose` (E_PASSPORT) proof as
   * decimal strings. Index layout per `celoGate.ts` `PASSPORT_DISCLOSE_INDEX`.
   */
  readonly pubSignals: readonly string[];

  /**
   * Preimage of the proof's `userIdentifier` signal (index 20):
   * `abi.encodePacked(bytes32(SelfApp.chainID), bytes32(userId), userDefinedData)`,
   * 0x-prefixed, at least 64 bytes. Signal 20 is `ripemd160(sha256(...))` of
   * these bytes, not the raw address, so the attester needs the preimage to
   * tie the proof to `account`; `verifyAndBind` takes the same bytes.
   */
  readonly userContextData: Hex;
}

/** What the Celo gate established before the signature was produced. */
export interface CeloGateReceipt {
  /** Celo chain id the gate read from (`42220`). */
  readonly chainId: string;
  /** Self's E_PASSPORT identity registry the roots were checked against. */
  readonly registry: Hex;
  /** `pubSignals[9]`, confirmed as a root Self published. */
  readonly merkleRoot: string;
  /** ISO `YYYY-MM-DD` decoded from the proof's date signals. */
  readonly proofDate: string;
}

/** Response from `signBind`. */
export interface SignBindResponse {
  /** Recovered signer address (must be allow-listed in `SelfAttesterRegistry`). */
  readonly attesterAddress: Hex;

  /** The 32-byte hash that was signed (equals `NullifierRegistry.attesterMessageHash`). */
  readonly messageHash: Hex;

  /** 65-byte EIP-191 personal_sign signature, ready for `verifyAttesterSig`. */
  readonly signature: Hex;

  /** Echoed for caller-side audit. */
  readonly chainId: string;
  readonly registry: Hex;
  readonly account: Hex;

  /** Echoed so the caller submits byte-identical bytes to `verifyAndBind`. */
  readonly userContextData: Hex;

  /** The evidence class that admitted this bind. Always `celo` (decision 0004). */
  readonly gate: 'celo';

  /** Celo-side facts the signature rests on. */
  readonly celo: CeloGateReceipt;
}

/** Request payload for `signRebind` (decision 0022): a bind request plus the registry epoch. */
export interface SignRebindRequest extends SignBindRequest {
  /** `NullifierRegistry.rebindCount[nullifier]` as the API read it; decimal string. */
  readonly epoch: string;
}

/** Response from `signRebind`: like a bind response, `messageHash` equals `rebindMessageHash`. */
export interface SignRebindResponse extends SignBindResponse {
  readonly epoch: string;
}

/** Ceremony actions, named as `CofferdamAccount4337.ACTION_*` hash them. */
export type CeremonyAction = 'enroll-first-high' | 'replace-partner';

/**
 * Request payload for `signCeremony` (decision 0016). Every field mirrors an
 * argument of `CofferdamAccount4337.ceremonyHash`; `cofferdam-api` reads the
 * account and derives them, this Worker checks the chain and registry pins and
 * the window and signs in its pinned form (`CEREMONY_SIGNATURE`, decision 0090
 * item 5). Bigints travel as decimal strings (see above).
 */
export interface SignCeremonyRequest {
  /** Must equal the attester's pinned `BASE_CHAIN_ID`, otherwise `WRONG_CHAIN_ID`. */
  readonly chainId: string;
  /**
   * The account's `CEREMONY_ATTESTERS`, which the plane read and checked
   * against its own pin. Must equal `CEREMONY_REGISTRY_ADDRESS`, otherwise
   * `REGISTRY_NOT_ALLOWED`; it is the EIP-712 `verifyingContract`.
   */
  readonly registry: Hex;
  /** The `CofferdamAccount4337` the ceremony is for. */
  readonly account: Hex;
  readonly action: CeremonyAction;
  /** `keccak256(newConfig)` of the authority config the account will store. */
  readonly newKeyHash: Hex;
  /** The signing Partner authority's `partnerId`, or 32 zero bytes for Managed. */
  readonly partnerId: Hex;
  /** The account's current `ceremonyNonce`. */
  readonly nonce: string;
  /** Validity window (unix seconds, `uint48`); at most one hour wide. */
  readonly notBefore: string;
  readonly expiry: string;
}

/** Response from `signCeremony`: the `CeremonyAttestation` the account takes. */
export interface SignCeremonyResponse {
  /** Recovered signer address (must be listed in `CofferdamCeremonyAttesterRegistry`). */
  readonly attesterAddress: Hex;
  /**
   * Equals `CofferdamAccount4337.ceremonyHash(...)` in the pinned form: the
   * EIP-712 digest the signature recovers over, or the hash EIP-191 wraps.
   */
  readonly messageHash: Hex;
  /** 65-byte signature, the `CeremonyAttestation.signature` bytes. */
  readonly signature: Hex;
  /** The form this Worker signs in: `eip712`, or `eip191` for Sepolia's deployed generation. */
  readonly signatureForm: 'eip191' | 'eip712';
  readonly registry: Hex;
  /** Echoed for caller-side audit and for building the on-chain struct. */
  readonly chainId: string;
  readonly account: Hex;
  readonly action: CeremonyAction;
  readonly nonce: string;
  readonly notBefore: string;
  readonly expiry: string;
}

/** A BabyJubJub point, 0x hex coordinates. */
export interface PepperPoint {
  readonly x: string;
  readonly y: string;
}

/**
 * Request payload for `evaluatePepper` (decision 0080, P1). The blinded point
 * and nothing else: who asked, and whether they may, is the plane's to know
 * (App Integrity and the quotas), never this Worker's.
 */
export interface EvaluatePepperRequest {
  readonly blindedQuery: PepperPoint;
}

/** Response from `evaluatePepper`: the evaluation and its proof, in the shape the phone's Rust client reads. */
export interface EvaluatePepperResponse {
  readonly pk: PepperPoint;
  readonly response_blinded: PepperPoint;
  readonly dlog_e: string;
  readonly dlog_s: string;
}

/**
 * The full RPC surface. `extends Rpc.WorkerEntrypointBranded` satisfies the
 * generic constraint on Cloudflare's `Service<T>` helper; the brand is purely
 * structural at type-check time.
 */
export interface AttesterRpc extends Rpc.WorkerEntrypointBranded {
  signBind(req: SignBindRequest): Promise<SignBindResponse>;
  signCeremony(req: SignCeremonyRequest): Promise<SignCeremonyResponse>;
  signRebind(req: SignRebindRequest): Promise<SignRebindResponse>;
  evaluatePepper(req: EvaluatePepperRequest): Promise<EvaluatePepperResponse>;
}

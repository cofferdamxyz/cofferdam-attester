// Copyright (c) 2026 Cofferdam Inc
// SPDX-License-Identifier: Apache-2.0
import { decodeAbiParameters, encodeAbiParameters, isHex, parseAbiParameters, size, slice, type Hex } from 'viem';

const fields = parseAbiParameters('bytes32,bytes32,uint256,uint256,bytes,string');
// Android's API writes the signing APK here and iOS the RP's website. The caller declares it and brings its own key, so
// this filters honest clients and authenticates neither an app nor a phone (workspace decision 0148, 2026-12-25).
const origins: readonly unknown[] = [
  'android:apk-key-hash:uvsZNIb_HP1Wi60eixsjaegt7bMJTGhO9JOhVjxU104',
  'https://cofferdam-dev.pages.dev',
];
const rpHash = '0x97fcbdd1fedabb8d55e8a079c29210d217ba12d92837618f0331c027b488ecf4';

// Check the exact assertion consumed by the dev authority. This gate supplements
// on-chain verification. It never issues a ceremony signature or signs a digest.
export function matchesDev(signature: Hex): boolean {
  try {
    if (!isHex(signature, { strict: true }) || signature.length > 8194 || signature.length % 2) return false;
    const decoded = decodeAbiParameters(fields, signature);
    if (encodeAbiParameters(fields, decoded) !== signature.toLowerCase()) return false;
    const [, , , , auth, client] = decoded;
    if (size(auth) < 37 || slice(auth, 0, 32) !== rpHash || (Number(slice(auth, 32, 33)) & 5) !== 5) return false;
    const data = JSON.parse(client) as Record<string, unknown>;
    return data.type === 'webauthn.get' && origins.includes(data.origin) &&
      (data.crossOrigin === false || data.crossOrigin === undefined) && !('topOrigin' in data);
  } catch {
    return false;
  }
}

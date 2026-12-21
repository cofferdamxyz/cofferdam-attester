import { expect, it } from 'vitest';
import { encodeAbiParameters, parseAbiParameters, sha256, stringToHex, zeroHash } from 'viem';
import { matchesPixel } from '../src/pixel/policy';

function fixture(rp = 'cofferdam-dev.pages.dev', flags = '05', extra = {}) {
  const data = { type: 'webauthn.get', origin: 'android:apk-key-hash:uvsZNIb_HP1Wi60eixsjaegt7bMJTGhO9JOhVjxU104', ...extra };
  return encodeAbiParameters(parseAbiParameters('bytes32,bytes32,uint256,uint256,bytes,string'), [
    zeroHash, zeroHash, 0n, 0n, `${sha256(stringToHex(rp))}${flags}00000000`, JSON.stringify(data),
  ]);
}
it('filters Pixel client evidence before the separate chain verification', () => {
  expect(matchesPixel(fixture())).toBe(true);
  expect(matchesPixel('0x')).toBe(false);
  expect(matchesPixel(fixture('cofferdam.xyz'))).toBe(false);
  for (const flags of ['01','04','00']) expect(matchesPixel(fixture(undefined,flags))).toBe(false);
  for (const extra of [{ origin: 'https://cofferdam-dev.pages.dev' }, { type: 'webauthn.create' }, { crossOrigin: true }])
    expect(matchesPixel(fixture(undefined,undefined,extra))).toBe(false);
});

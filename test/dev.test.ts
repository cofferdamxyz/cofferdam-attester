import { expect, it } from 'vitest';
import { encodeAbiParameters, parseAbiParameters, sha256, stringToHex, zeroHash } from 'viem';
import { matchesDev } from '../src/dev/policy';

function fixture(rp = 'cofferdam-dev.pages.dev', flags = '05', extra = {}) {
  const data = { type: 'webauthn.get', origin: 'android:apk-key-hash:uvsZNIb_HP1Wi60eixsjaegt7bMJTGhO9JOhVjxU104', ...extra };
  return encodeAbiParameters(parseAbiParameters('bytes32,bytes32,uint256,uint256,bytes,string'), [
    zeroHash, zeroHash, 0n, 0n, `${sha256(stringToHex(rp))}${flags}00000000`, JSON.stringify(data),
  ]);
}
it('filters Dev client evidence before the separate chain verification', () => {
  expect(matchesDev(fixture())).toBe(true);
  expect(matchesDev('0x')).toBe(false);
  expect(matchesDev(fixture('cofferdam.xyz'))).toBe(false);
  for (const flags of ['01','04','00']) expect(matchesDev(fixture(undefined,flags))).toBe(false);
  for (const extra of [{ origin: 'https://cofferdam-dev.pages.dev' }, { type: 'webauthn.create' }, { crossOrigin: true }])
    expect(matchesDev(fixture(undefined,undefined,extra))).toBe(false);
});

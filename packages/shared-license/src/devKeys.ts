import { DEV_TEST_PUBLIC_KEYS } from './publicKeys.js';
import type { LicenseAlgorithm, LicenseKeyPair } from './types.js';

export interface DevTestKeyPairEntry extends LicenseKeyPair {
  kid: 'dev-test-p256-v1' | 'dev-test-ed25519-v1';
  algorithm: LicenseAlgorithm;
  isDemoKey: true;
}

const p256Public = DEV_TEST_PUBLIC_KEYS['dev-test-p256-v1'];
const ed25519Public = DEV_TEST_PUBLIC_KEYS['dev-test-ed25519-v1'];

if (!p256Public || !ed25519Public) {
  throw new Error('Missing expected dev-test public keys in publicKeys.ts');
}

/**
 * NON-PRODUCTION DEV/TEST KEYPAIRS ONLY.
 * Exported exclusively behind subpath "@suite/license/dev-keys" for unit tests,
 * E2E verification, and `tools/license-keygen.mjs --dev-test`.
 * NEVER import in web studio bundles and NEVER use for paid production licenses.
 */
export const DEV_TEST_KEYPAIRS: Readonly<{
  es256: DevTestKeyPairEntry;
  ed25519: DevTestKeyPairEntry;
}> = Object.freeze({
  es256: Object.freeze({
    kid: 'dev-test-p256-v1',
    algorithm: 'ES256',
    isDemoKey: true,
    publicJwk: p256Public,
    privateJwk: Object.freeze({
      kty: 'EC',
      crv: 'P-256',
      x: '1CWTNVIRiG1lnekdV31XQ6VxdPHju8rpsETTCcf05LE',
      y: 'Fo9zNLduzMKlE2qDXjf_Ar2IyRJWxrQK3c6404JMz6o',
      d: 'tYcFzg_rYNfpA4EUCU3lrFdD-P3j6uP18CeXiMTWv4A',
    }),
  }),
  ed25519: Object.freeze({
    kid: 'dev-test-ed25519-v1',
    algorithm: 'EdDSA',
    isDemoKey: true,
    publicJwk: ed25519Public,
    privateJwk: Object.freeze({
      kty: 'OKP',
      crv: 'Ed25519',
      x: 'GEtU2zyuZHYPWSUYU3XVn7wGGgnufdXVI45GRRXsDuo',
      d: 'LDFyKl-mS5fwbmBtVgnQ3XgqTc6VJX7vypISwuHLso0',
    }),
  }),
});

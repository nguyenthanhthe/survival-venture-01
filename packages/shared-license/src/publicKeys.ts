/**
 * Public-key ring and clearly labeled dev-test demo preview keys ONLY.
 *
 * SECURITY INVARIANT:
 * - Contains ZERO private key coordinates ("d").
 * - Production private keys are NEVER committed to Git.
 * - After CP-3 offline key generation, add ONLY the production public JWK to PROD_PUBLIC_KEYS.
 */

export const DEV_TEST_PUBLIC_KEYS: Readonly<Record<string, JsonWebKey>> = Object.freeze({
  'dev-test-p256-v1': Object.freeze({
    kty: 'EC',
    crv: 'P-256',
    x: '1CWTNVIRiG1lnekdV31XQ6VxdPHju8rpsETTCcf05LE',
    y: 'Fo9zNLduzMKlE2qDXjf_Ar2IyRJWxrQK3c6404JMz6o',
  }),
  'dev-test-ed25519-v1': Object.freeze({
    kty: 'OKP',
    crv: 'Ed25519',
    x: 'GEtU2zyuZHYPWSUYU3XVn7wGGgnufdXVI45GRRXsDuo',
  }),
});

/**
 * Production public keys populated after off-repo key generation (CP-3).
 * Private signing JWK for 'prod-k1' is stored strictly offline outside Git.
 */
export const PROD_PUBLIC_KEYS: Readonly<Record<string, JsonWebKey>> = Object.freeze({
  'prod-k1': Object.freeze({
    kty: 'EC',
    crv: 'P-256',
    x: '_i-3QvZMljxJlrIUNzNmE2qNChSaA8_CsSJoge7nFoo',
    y: '2hemRMLSAgG1ZcGnvXYumrNfstXiUSTJypAI_qyWTnI',
  }),
});

/**
 * Default verification keyring combining labeled dev-test public keys and production public keys.
 */
export const DEFAULT_PUBLIC_KEYS: Readonly<Record<string, JsonWebKey>> = Object.freeze({
  ...DEV_TEST_PUBLIC_KEYS,
  ...PROD_PUBLIC_KEYS,
});

/**
 * Pre-signed universal ECDSA P-256 demo preview key (dev-test-p256-v1).
 * Strictly for unit tests, E2E verification, and interactive sandbox demo preview — NOT a commercial license.
 * Payload: { v: 1, iss: 'survival-venture-01', kid: 'dev-test-p256-v1', prod: 'suite',
 *            tier: 'pro', seats: 1, sub: 'demo-preview@zeroegress.local', iat: 1795737600, exp: null }
 */
export const DEV_TEST_DEMO_LICENSE_KEY =
  'ZS1.eyJleHAiOm51bGwsImlhdCI6MTc5NTczNzYwMCwiaXNzIjoic3Vydml2YWwtdmVudHVyZS0wMSIsImtpZCI6ImRldi10ZXN0LXAyNTYtdjEiLCJwcm9kIjoic3VpdGUiLCJzZWF0cyI6MSwic3ViIjoiZGVtby1wcmV2aWV3QHplcm9lZ3Jlc3MubG9jYWwiLCJ0aWVyIjoicHJvIiwidiI6MX0.ZXQr9ITBhKh550N5GMp4PD_xtevyPUpmpDHAF4GPXXHPz_hH8QMKIoDoIOCJXWSIEE3VULlgxLKmXmwh_iB_6w' as const;

/**
 * Pre-signed Ed25519 demo preview key (dev-test-ed25519-v1) for dual-algorithm verification.
 * Strictly for development and testing — NOT a commercial license.
 */
export const DEV_TEST_DEMO_ED25519_LICENSE_KEY =
  'ZS1E.eyJleHAiOm51bGwsImlhdCI6MTc5NTczNzYwMCwiaXNzIjoic3Vydml2YWwtdmVudHVyZS0wMSIsImtpZCI6ImRldi10ZXN0LWVkMjU1MTktdjEiLCJwcm9kIjoic3VpdGUiLCJzZWF0cyI6MSwic3ViIjoiZGVtby1wcmV2aWV3QHplcm9lZ3Jlc3MubG9jYWwiLCJ0aWVyIjoicHJvIiwidiI6MX0.hqZH5k4dhrt_AmlQuJlK9JHjzB0qucpR_d0tSmd6gjsxmysE_T4ddW7iT_l_ClUR-RidCDaMDle4ZtkHOTSoCw' as const;

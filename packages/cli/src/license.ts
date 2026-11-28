import { verifyLicenseKey, type LicenseProduct, type LicenseVerificationResult } from '@suite/license';
import { CliUsageError } from './args.js';

export interface CliLicenseContext {
  readonly provided: boolean;
  readonly valid: boolean;
  readonly result?: LicenseVerificationResult;
}

export async function resolveCliLicense(
  flagKey: string | undefined,
  expectedProduct: LicenseProduct,
  requirePro: boolean,
  featureLabel: string,
): Promise<CliLicenseContext> {
  const envKey = process.env.ZEROEGRESS_LICENSE_KEY;
  const rawKey = flagKey !== undefined ? flagKey : envKey;

  if (rawKey === undefined || rawKey.trim().length === 0) {
    if (flagKey !== undefined) {
      throw new CliUsageError('Invalid license key: --license-key cannot be empty.');
    }
    if (requirePro) {
      throw new CliUsageError(
        `Pro license required for ${featureLabel}. Pass --license-key <key> or set ZEROEGRESS_LICENSE_KEY.`,
      );
    }
    return { provided: false, valid: false };
  }

  const result = await verifyLicenseKey(rawKey.trim(), expectedProduct);
  if (!result.valid) {
    throw new CliUsageError(
      `License verification failed (${result.error ?? 'INVALID_FORMAT'}) for product "${expectedProduct}".`,
    );
  }

  return { provided: true, valid: true, result };
}

import {
  DEV_TEST_DEMO_LICENSE_KEY,
  doesLicenseCoverProduct,
  verifyLicenseKey,
  type LicenseProduct,
  type LicenseVerificationResult,
} from '@suite/license';

export const LICENSE_STORAGE_KEY = 'zeroegress_license_key';

export interface ActiveLicenseState {
  readonly key: string;
  readonly result: LicenseVerificationResult | null;
}

export function loadStoredLicenseKey(): string {
  try {
    return window.localStorage.getItem(LICENSE_STORAGE_KEY) ?? '';
  } catch {
    return '';
  }
}

export function saveStoredLicenseKey(key: string): void {
  try {
    if (key.trim().length === 0) {
      window.localStorage.removeItem(LICENSE_STORAGE_KEY);
    } else {
      window.localStorage.setItem(LICENSE_STORAGE_KEY, key.trim());
    }
  } catch {
    // Ignore storage restriction errors in private contexts
  }
}

export async function verifyAndResolveLicense(key: string): Promise<LicenseVerificationResult> {
  const trimmed = key.trim();
  if (!trimmed) {
    return { valid: false, error: 'INVALID_FORMAT' };
  }
  return verifyLicenseKey(trimmed);
}

export function hasProAccess(
  state: ActiveLicenseState,
  product: LicenseProduct,
): boolean {
  if (!state.result?.valid || !state.result.payload) {
    return false;
  }
  return doesLicenseCoverProduct(state.result.payload.prod, product);
}

export { DEV_TEST_DEMO_LICENSE_KEY };

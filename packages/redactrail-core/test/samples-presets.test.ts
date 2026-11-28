import { describe, expect, it } from 'vitest';
import {
  BUILTIN_SAMPLES,
  decodePresetHash,
  encodePresetHash,
  getSampleDataset,
  normalizeSampleId,
  parsePresetHash,
  scanAndRedact,
  serializePresetHash,
} from '../src/index.js';

describe('RT-09: Built-In Synthetic Sample Datasets & Safe Preset URLs', () => {
  it('provides all 5 canonical synthetic datasets with short aliases and rich realistic findings', () => {
    expect(BUILTIN_SAMPLES.length).toBe(5);
    const canonicalIds = BUILTIN_SAMPLES.map((s) => s.id);
    expect(canonicalIds).toEqual(['har-leak', 'incident-log', 'ai-prompt', 'customer-csv', 'prod-env']);

    // Short alias normalization
    expect(normalizeSampleId('har')).toBe('har-leak');
    expect(normalizeSampleId('log')).toBe('incident-log');
    expect(normalizeSampleId('ai')).toBe('ai-prompt');
    expect(normalizeSampleId('csv')).toBe('customer-csv');
    expect(normalizeSampleId('env')).toBe('prod-env');
    expect(normalizeSampleId('unknown')).toBeUndefined();

    expect(getSampleDataset('har')?.id).toBe('har-leak');
    expect(getSampleDataset('ai')?.id).toBe('ai-prompt');
    expect(getSampleDataset('prod-env')?.id).toBe('prod-env');

    for (const sample of BUILTIN_SAMPLES) {
      const res = scanAndRedact(sample.content, {
        fileName: sample.fileName,
        mode: sample.recommendedMode,
      });
      expect(res.detectedFormat).toBe(sample.format);
      expect(res.findings.length).toBeGreaterThanOrEqual(5);
      expect(res.residualRisk.passed).toBe(true);
    }
  });

  it('strictly allowlists preset hash params and NEVER serializes or reflects raw user input', () => {
    const hash = serializePresetHash({
      sample: 'har-leak',
      mode: 'tokenize',
      format: 'har',
      errorsOnly: true,
    });
    expect(hash).toBe('#sample=har-leak&mode=tokenize&format=har&errorsOnly=true');
    expect(encodePresetHash({ sample: 'har-leak', mode: 'mask' })).toBe('#sample=har-leak&mode=mask');

    const parsed = parsePresetHash(hash);
    expect(parsed).toEqual({
      sample: 'har-leak',
      mode: 'tokenize',
      format: 'har',
      errorsOnly: true,
    });

    // Short aliases normalize to canonical IDs
    expect(decodePresetHash('#sample=ai&mode=tokenize&errorsOnly=0')).toEqual({
      sample: 'ai-prompt',
      mode: 'tokenize',
      errorsOnly: false,
    });

    // Hostile / raw-content / prototype keys are dropped completely
    const hostileSerialize = serializePresetHash({
      sample: 'prod-env',
      input: 'SECRET_TOKEN=super_secret_value_12345',
      content: '<script>alert(1)</script>',
      text: 'raw user data',
      vault: '{"entries":[]}',
    } as Record<string, unknown>);
    expect(hostileSerialize).toBe('#sample=prod-env');
    expect(hostileSerialize).not.toContain('super_secret_value');
    expect(hostileSerialize).not.toContain('script');

    const hostileParse = parsePresetHash(
      '#sample=../../etc/passwd&mode=evil&input=secret123&__proto__=polluted&format=json',
    );
    expect(hostileParse).toEqual({ format: 'json' });
    expect(Object.keys(hostileParse)).toEqual(['format']);

    // Oversized hash (>512 chars) rejected completely
    expect(parsePresetHash(`#sample=har-leak&pad=${'a'.repeat(600)}`)).toEqual({});
  });
});

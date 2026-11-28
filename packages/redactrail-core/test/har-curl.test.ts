import { describe, expect, it } from 'vitest';
import { buildSanitizedCurlFromHar, getSampleDataset, scanAndRedact } from '../src/index.js';

describe('HAR 1.2 Sanitized cURL Exporter', () => {
  it('exports scrubbed HAR requests into shell-escaped cURL commands with zero raw secrets', () => {
    const sample = getSampleDataset('har-leak');
    expect(sample).toBeDefined();
    const scan = scanAndRedact(sample!.content, { fileName: sample!.fileName, mode: 'mask' });
    expect(scan.residualRisk.passed).toBe(true);

    const allCurl = buildSanitizedCurlFromHar(scan.sanitized);
    expect(allCurl).toContain("curl -X '");
    expect(allCurl).not.toContain('Bearer eyJ');
    expect(allCurl).not.toContain('AKIA');

    const errOnlyCurl = buildSanitizedCurlFromHar(scan.sanitized, { errorsOnly: true });
    expect(errOnlyCurl).toContain('# HTTP 500');
    expect(errOnlyCurl).not.toContain('# HTTP 200');
  });

  it('safely shell-escapes single quotes and skips HTTP/2 pseudo-headers and Content-Length', () => {
    const har = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            request: {
              method: 'POST',
              url: "https://api.example.com/v1/users?q=o'reilly",
              headers: [
                { name: ':authority', value: 'api.example.com' },
                { name: 'Content-Length', value: '42' },
                { name: 'Authorization', value: '[REDACTED:AUTH_HEADER]' },
                { name: 'Content-Type', value: 'application/json' },
              ],
              postData: {
                mimeType: 'application/json',
                text: `{"note":"it's scrubbed"}`,
              },
            },
            response: { status: 401 },
          },
        ],
      },
    });

    const out = buildSanitizedCurlFromHar(har);
    expect(out).toContain('# HTTP 401');
    expect(out).not.toContain(':authority');
    expect(out).not.toContain('Content-Length');
    expect(out).toContain(`'https://api.example.com/v1/users?q=o'\\''reilly'`);
    expect(out).toContain(`--data-raw '{"note":"it'\\''s scrubbed"}'`);
  });

  it('returns empty string gracefully on invalid JSON', () => {
    expect(buildSanitizedCurlFromHar('{broken')).toBe('');
  });
});

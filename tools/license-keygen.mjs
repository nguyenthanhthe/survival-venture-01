#!/usr/bin/env node
/**
 * ZeroEgress DevSec Suite — Offline License Keygen & Verifier Tool
 *
 * SECURITY RULE:
 * - Zero production private keys are stored in this repository.
 * - Run `init` strictly offline on an operator machine outside this repo.
 * - Commit ONLY the resulting public JWK into packages/shared-license/src/publicKeys.ts.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

async function loadLicensePkg() {
  const distPath = path.join(repoRoot, 'packages/shared-license/dist/index.js');
  if (!existsSync(distPath)) {
    throw new Error(
      'Missing packages/shared-license/dist/index.js. Run `pnpm --filter @suite/license build` first.',
    );
  }
  return import(pathToFileURL(distPath).href);
}

function parseFlags(args) {
  const flags = {};
  const positionals = [];
  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];
    if (tok.startsWith('--')) {
      const eq = tok.indexOf('=');
      if (eq >= 0) {
        flags[tok.slice(2, eq)] = tok.slice(eq + 1);
      } else if (args[i + 1] && !args[i + 1].startsWith('--')) {
        flags[tok.slice(2)] = args[i + 1];
        i += 1;
      } else {
        flags[tok.slice(2)] = 'true';
      }
    } else {
      positionals.push(tok);
    }
  }
  return { flags, positionals };
}

function printHelp() {
  process.stdout.write(
    [
      'ZeroEgress Offline License Keygen Tool',
      '',
      'Commands:',
      '  demo [--alg ES256|EdDSA]            Print the built-in dev-test demo preview key',
      '  init --alg ES256|EdDSA --kid <id> [--out <dir>]',
      '                                      Generate a fresh offline keypair (never commit private key!)',
      '  mint --key <private.jwk.json> --kid <id> --prod redactrail|pipeguard|suite',
      '       --tier pro|team [--seats 1] [--sub customer] [--count 1] [--alg ES256|EdDSA] [--exp <unix>]',
      '  verify <key> [--prod redactrail|pipeguard|suite] [--pub <public.jwk.json> --kid <id>]',
      '',
    ].join('\n'),
  );
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  if (!cmd || cmd === '--help' || cmd === '-h') {
    printHelp();
    return;
  }

  const lic = await loadLicensePkg();
  const { flags, positionals } = parseFlags(rest);

  if (cmd === 'demo') {
    const alg = (flags.alg ?? 'ES256').toUpperCase();
    const key =
      alg === 'EDDSA' || alg === 'ED25519'
        ? lic.DEV_TEST_DEMO_ED25519_LICENSE_KEY
        : lic.DEV_TEST_DEMO_LICENSE_KEY;
    process.stdout.write(`${key}\n`);
    return;
  }

  if (cmd === 'init') {
    const alg = flags.alg === 'EdDSA' ? 'EdDSA' : 'ES256';
    const kid = flags.kid || `prod-${alg.toLowerCase()}-v1`;
    const pair = await lic.generateKeyPair(alg);
    if (flags.out) {
      mkdirSync(flags.out, { recursive: true });
      const privFile = path.join(flags.out, `${kid}.private.jwk.json`);
      const pubFile = path.join(flags.out, `${kid}.public.jwk.json`);
      writeFileSync(privFile, `${JSON.stringify(pair.privateJwk, null, 2)}\n`, { mode: 0o600 });
      writeFileSync(pubFile, `${JSON.stringify(pair.publicJwk, null, 2)}\n`);
      process.stdout.write(
        JSON.stringify({ kid, alg, privateKeyPath: privFile, publicKeyPath: pubFile }, null, 2) +
          '\n',
      );
    } else {
      process.stdout.write(
        JSON.stringify({ kid, alg, publicJwk: pair.publicJwk, privateJwk: pair.privateJwk }, null, 2) +
          '\n',
      );
    }
    return;
  }

  if (cmd === 'mint') {
    if (!flags.key) {
      throw new Error('Missing required --key <private.jwk.json>');
    }
    const privateJwk = JSON.parse(readFileSync(flags.key, 'utf8'));
    const alg = flags.alg === 'EdDSA' || privateJwk.crv === 'Ed25519' ? 'EdDSA' : 'ES256';
    const kid = flags.kid || 'prod-k1';
    const prod = flags.prod || 'suite';
    const tier = flags.tier || 'pro';
    const seats = Number.parseInt(flags.seats || (tier === 'team' ? '10' : '1'), 10);
    const count = Number.parseInt(flags.count || '1', 10);
    const exp = flags.exp ? Number.parseInt(flags.exp, 10) : null;
    const now = Math.floor(Date.now() / 1000);

    for (let i = 0; i < count; i += 1) {
      const sub = count > 1 ? `${flags.sub || 'license'}-${String(i + 1).padStart(4, '0')}` : flags.sub || 'customer';
      const key = await lic.signLicensePayload(
        {
          v: 1,
          iss: 'survival-venture-01',
          kid,
          prod,
          tier,
          seats,
          sub,
          iat: now,
          exp,
        },
        privateJwk,
        alg,
      );
      process.stdout.write(`${key}\n`);
    }
    return;
  }

  if (cmd === 'verify') {
    const key = positionals[0] || flags.key;
    if (!key) {
      throw new Error('Missing license key argument.');
    }
    let publicKeys;
    if (flags.pub && flags.kid) {
      publicKeys = {
        ...lic.DEFAULT_PUBLIC_KEYS,
        [flags.kid]: JSON.parse(readFileSync(flags.pub, 'utf8')),
      };
    }
    const res = await lic.verifyLicenseKey(key, flags.prod, publicKeys ? { publicKeys } : undefined);
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    if (!res.valid) {
      process.exitCode = 1;
    }
    return;
  }

  throw new Error(`Unknown command "${cmd}". Run with --help.`);
}

main().catch((err) => {
  process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exitCode = 2;
});

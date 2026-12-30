#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({ pkgSlug: 'lunanet-bpv7-pqc', starterSkuId: 'syz-pqc-radar-mtc-starter-mo', cliffSlug: 'cnsa2-cra-nis2-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * CLI for @syzygy-pqc/lunanet-bpv7-pqc v1.1.0 (RFC 9171 BPv7 + RFC 9172 BPSec + FIPS 203/204)
 * Commands:
 *   lunanet-bpv7-pqc keygen [--eid dtn://node/sc] [--out-pub pub.json] [--out-priv priv.json]
 *   lunanet-bpv7-pqc seal --payload <file> [--recipient-pub pub.json] [--sender-priv priv.json]
 *                         [--out bundle.bpv7] [--out-keys ephemeral-keys.json]
 *   lunanet-bpv7-pqc verify --bundle <file> --sender-pub <pub.json> [--json] [--sarif] [--cbom]
 *   lunanet-bpv7-pqc unseal --bundle <file> --recipient-priv <priv.json> [--sender-pub <pub.json>] [--out <file>]
 *   lunanet-bpv7-pqc budget [--distance-km 384400] [--rate-gbps 0.26] [--rekey-sec 60] [--dark-count-hz 3700]
 *   lunanet-bpv7-pqc selftest [--json] [--sarif] [--cbom]
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  PACKAGE_VERSION,
  buildLunaNetCbom,
  buildLunaNetSarif,
  computeCislunarPlobVsPqcBudget,
  createLunaNetNodeIdentity,
  runSelfTest,
  sealBpv7PqcBundle,
  unsealBpv7PqcBundle,
  verifyBpv7PqcBundle,
} from '../src/index.mjs';

function parseArg(args, flag, fallback = '') {
  const idx = args.indexOf(flag);
  if (idx >= 0 && idx + 1 < args.length) return args[idx + 1];
  return fallback;
}

function hasFlag(args, flag) {
  return args.includes(flag);
}

function readJsonFile(filePath, label) {
  try {
    return JSON.parse(fs.readFileSync(path.resolve(filePath), 'utf8'));
  } catch (err) {
    console.error(`Failed to read ${label} (${filePath}): ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
}

function readBundleBytes(filePath) {
  try {
    const raw = fs.readFileSync(path.resolve(filePath));
    // Support both raw binary RFC 9171 CBOR (.bpv7, starts with 0x9F) and JSON wrapper ({ bundleBase64 })
    if (raw.length > 0 && raw[0] === 0x9f) return raw;
    const parsed = JSON.parse(raw.toString('utf8'));
    if (typeof parsed?.bundleBase64 === 'string') {
      return Buffer.from(parsed.bundleBase64, 'base64');
    }
    throw new Error('File is neither raw RFC 9171 CBOR (0x9F...) nor JSON with bundleBase64');
  } catch (err) {
    console.error(`Failed to read BPv7 bundle (${filePath}): ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
}

const args = process.argv.slice(2);
const cmd = args[0] ?? 'selftest';

if (cmd === '-v' || cmd === '--version') {
  console.log(PACKAGE_VERSION);
  process.exit(0);
}

if (cmd === '-h' || cmd === '--help') {
  console.log(`@syzygy-pqc/lunanet-bpv7-pqc v${PACKAGE_VERSION} (RFC 9171 BPv7 + RFC 9172 BPSec + FIPS 203/204)

Commands:
  keygen   [--eid dtn://node/sc] [--out-pub pub.json] [--out-priv priv.json]
  seal     --payload <file> [--recipient-pub pub.json] [--sender-priv priv.json] [--out bundle.bpv7] [--out-keys keys.json]
  verify   --bundle <file> --sender-pub <pub.json> [--json] [--sarif] [--cbom]
  unseal   --bundle <file> --recipient-priv <priv.json> [--sender-pub <pub.json>] [--out plaintext]
  budget   [--distance-km 384400] [--rate-gbps 0.26] [--rekey-sec 60] [--dark-count-hz 3700] [--rep-rate-hz 1e9]
  selftest [--json] [--sarif] [--cbom]`);
  process.exit(0);
}

try {
  if (cmd === 'keygen') {
    const eid = parseArg(args, '--eid', 'dtn://lunanet-gateway-01/sc');
    const outPub = parseArg(args, '--out-pub', '');
    const outPriv = parseArg(args, '--out-priv', '');
    const identity = createLunaNetNodeIdentity({ nodeEid: eid });
    if (outPub) {
      fs.writeFileSync(path.resolve(outPub), JSON.stringify(identity.publicBundle, null, 2), 'utf8');
    }
    if (outPriv) {
      fs.writeFileSync(path.resolve(outPriv), JSON.stringify(identity.privateBundle, null, 2), { encoding: 'utf8', mode: 0o600 });
    }
    console.log(
      JSON.stringify(
        {
          ok: true,
          nodeEid: identity.nodeEid,
          fingerprintSha256: identity.fingerprintSha256,
          outPub: outPub || null,
          outPriv: outPriv || null,
          publicBundle: outPub ? undefined : identity.publicBundle,
        },
        null,
        2,
      ),
    );
    process.exit(0);
  }

  if (cmd === 'budget') {
    const budget = computeCislunarPlobVsPqcBudget({
      distanceKm: Number(parseArg(args, '--distance-km', '384400')),
      rateGbps: Number(parseArg(args, '--rate-gbps', '0.26')),
      rekeySec: Number(parseArg(args, '--rekey-sec', '60')),
      darkCountHz: Number(parseArg(args, '--dark-count-hz', '3700')),
      repRateHz: Number(parseArg(args, '--rep-rate-hz', '1000000000')),
    });
    console.log(JSON.stringify(budget, null, 2));
    process.exit(0);
  }

  if (cmd === 'seal') {
    const payloadPath = parseArg(args, '--payload', '');
    if (!payloadPath) {
      console.error('Usage: lunanet-bpv7-pqc seal --payload <file> [--recipient-pub pub.json] [--sender-priv priv.json] [--out bundle.bpv7] [--out-keys keys.json]');
      process.exit(2);
    }
    const payload = fs.readFileSync(path.resolve(payloadPath));
    const recipientPubPath = parseArg(args, '--recipient-pub', '');
    const senderPrivPath = parseArg(args, '--sender-priv', '');
    const outPath = parseArg(args, '--out', '');
    const outKeysPath = parseArg(args, '--out-keys', '');

    let recipientPub;
    let senderPriv;
    let ephemeralKeys = null;

    if (recipientPubPath && senderPrivPath) {
      recipientPub = readJsonFile(recipientPubPath, 'recipient public key');
      senderPriv = readJsonFile(senderPrivPath, 'sender private key');
    } else {
      // Never discard keys silently! Generate a decryptable identity pair and require/emit keys cleanly.
      const eph = createLunaNetNodeIdentity({
        nodeEid: parseArg(args, '--source-eid', 'dtn://lunanet-gateway-01/sc'),
      });
      recipientPub = eph.publicBundle;
      senderPriv = eph.privateBundle;
      ephemeralKeys = {
        warning: 'Ephemeral ML-KEM-1024 + ML-DSA-87 keys generated; save securely to unseal/verify.',
        publicBundle: eph.publicBundle,
        privateBundle: eph.privateBundle,
      };
      if (outKeysPath) {
        fs.writeFileSync(path.resolve(outKeysPath), JSON.stringify(ephemeralKeys, null, 2), {
          encoding: 'utf8',
          mode: 0o600,
        });
      }
    }

    const sealed = sealBpv7PqcBundle({
      payload,
      sourceEid: parseArg(args, '--source-eid', senderPriv.nodeEid || 'dtn://lunanet-gateway-01/sc'),
      destinationEid: parseArg(args, '--dest-eid', recipientPub.nodeEid || 'dtn://esa-moonlight-lcns/ground'),
      recipientKemPublicKey: recipientPub.mlKem1024PublicKeyB64,
      senderDsaSecretKey: senderPriv.mlDsa87SecretKeyB64,
    });

    if (outPath) {
      const resolved = path.resolve(outPath);
      if (resolved.endsWith('.json')) {
        fs.writeFileSync(
          resolved,
          JSON.stringify(
            {
              schemaVersion: 'syzygy-lunanet-bpv7-bundle.v1',
              rfc9171Version: 7,
              bundleBase64: sealed.bundleBase64,
              bundleSizeBytes: sealed.bundleSizeBytes,
              sourceEid: sealed.sourceEid,
              destinationEid: sealed.destinationEid,
              dualCommitmentHex: sealed.dualCommitmentHex,
              senderPublicBundle: {
                nodeEid: senderPriv.nodeEid,
                mlDsa87PublicKeyB64: senderPriv.mlDsa87PublicKeyB64,
              },
            },
            null,
            2,
          ),
          'utf8',
        );
      } else {
        fs.writeFileSync(resolved, sealed.bundleBytes);
      }
      console.log(
        JSON.stringify(
          {
            ok: true,
            outPath: resolved,
            bundleSizeBytes: sealed.bundleSizeBytes,
            kemCipherTextBytes: sealed.kemCipherTextBytes,
            mlDsa87SignatureBytes: sealed.mlDsa87SignatureBytes,
            ephemeralKeysPath: outKeysPath || null,
          },
          null,
          2,
        ),
      );
    } else {
      console.log(
        JSON.stringify(
          {
            ok: true,
            bundleBase64: sealed.bundleBase64,
            bundleSizeBytes: sealed.bundleSizeBytes,
            sourceEid: sealed.sourceEid,
            destinationEid: sealed.destinationEid,
            ephemeralKeys: outKeysPath ? undefined : ephemeralKeys,
          },
          null,
          2,
        ),
      );
    }
    process.exit(0);
  }

  if (cmd === 'verify') {
    const bundlePath = parseArg(args, '--bundle', args[1] && !args[1].startsWith('--') ? args[1] : '');
    const senderPubPath = parseArg(args, '--sender-pub', '');
    if (!bundlePath || !senderPubPath) {
      console.error('Usage: lunanet-bpv7-pqc verify --bundle <file> --sender-pub <pub.json> [--json] [--sarif] [--cbom]');
      process.exit(2);
    }
    const bundleBytes = readBundleBytes(bundlePath);
    const pubDoc = readJsonFile(senderPubPath, 'sender public key');
    const pubKeyB64 = pubDoc.mlDsa87PublicKeyB64 || pubDoc.publicBundle?.mlDsa87PublicKeyB64;
    const result = verifyBpv7PqcBundle(bundleBytes, pubKeyB64);

    if (hasFlag(args, '--sarif')) {
      console.log(JSON.stringify(buildLunaNetSarif(result, bundlePath), null, 2));
    } else if (hasFlag(args, '--cbom')) {
      console.log(JSON.stringify(buildLunaNetCbom(), null, 2));
    } else {
      console.log(JSON.stringify(result, null, 2));
    }
    process.exit(result.valid ? 0 : 1);
  }

  if (cmd === 'unseal') {
    const bundlePath = parseArg(args, '--bundle', args[1] && !args[1].startsWith('--') ? args[1] : '');
    const recipPrivPath = parseArg(args, '--recipient-priv', '');
    const senderPubPath = parseArg(args, '--sender-pub', '');
    const outPath = parseArg(args, '--out', '');
    if (!bundlePath || !recipPrivPath) {
      console.error('Usage: lunanet-bpv7-pqc unseal --bundle <file> --recipient-priv <priv.json> [--sender-pub <pub.json>] [--out <file>]');
      process.exit(2);
    }
    const bundleBytes = readBundleBytes(bundlePath);
    const privDoc = readJsonFile(recipPrivPath, 'recipient private key');
    const kemSecB64 = privDoc.mlKem1024SecretKeyB64 || privDoc.privateBundle?.mlKem1024SecretKeyB64;
    let senderDsaPubB64 = null;
    if (senderPubPath) {
      const pubDoc = readJsonFile(senderPubPath, 'sender public key');
      senderDsaPubB64 = pubDoc.mlDsa87PublicKeyB64 || pubDoc.publicBundle?.mlDsa87PublicKeyB64;
    }
    const result = unsealBpv7PqcBundle(bundleBytes, kemSecB64, senderDsaPubB64);
    if (!result.valid) {
      console.error(JSON.stringify(result, null, 2));
      process.exit(1);
    }
    if (outPath) {
      fs.writeFileSync(path.resolve(outPath), result.plaintext);
      console.log(
        JSON.stringify(
          {
            ok: true,
            bibVerified: result.bibVerified,
            payloadBytes: result.payloadBytes,
            outPath: path.resolve(outPath),
            metadata: result.metadata,
          },
          null,
          2,
        ),
      );
    } else {
      console.log(
        JSON.stringify(
          {
            ok: true,
            bibVerified: result.bibVerified,
            payloadBytes: result.payloadBytes,
            plaintextUtf8: result.plaintextUtf8,
            metadata: result.metadata,
          },
          null,
          2,
        ),
      );
    }
    process.exit(0);
  }

  if (cmd === 'selftest') {
    const res = runSelfTest();
    if (hasFlag(args, '--sarif')) {
      console.log(JSON.stringify(buildLunaNetSarif(res.verified, 'selftest-bundle.bpv7'), null, 2));
    } else if (hasFlag(args, '--cbom')) {
      console.log(JSON.stringify(buildLunaNetCbom(), null, 2));
    } else {
      console.log(
        JSON.stringify(
          {
            ok: res.ok,
            version: PACKAGE_VERSION,
            channelLossDb: res.budget.channelLossDb,
            darkCountQber: res.budget.darkCountQber,
            plobQkdWithDarkCountsBps: res.budget.plobQkdWithDarkCountsBps,
            pqcOverheadPct: res.budget.pqcOverheadPct,
            binaryBundleBytes: res.sealed.bundleSizeBytes,
            bibMlDsa87Verified: res.verified.valid,
            bcbMlKem1024Unsealed: res.unsealed.valid,
          },
          null,
          2,
        ),
      );
    }
    process.exit(0);
  }

  console.error(`Unknown command: ${cmd}. Use keygen | seal | verify | unseal | budget | selftest.`);
  process.exit(2);
} catch (err) {
  console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(2);
}

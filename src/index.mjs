/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/lunanet-bpv7-pqc v1.1.0 — Core Library
 * Minimal Dependencies: `@noble/post-quantum` (audited FIPS 203/204) + Node.js >=22 `node:crypto`.
 *
 * Implements:
 *   1. Deterministic RFC 8949 CBOR + RFC 9171 (BPv7) + RFC 9172 (BPSec) binary framing
 *      with REAL FIPS 203 `ML-KEM-1024` + `HKDF-SHA-512` + `AES-256-GCM` (BCB) and
 *      REAL FIPS 204 `ML-DSA-87` (BIB), aligned to NASA LunaNet LNIS v5.
 *   2. Cislunar optical far-field diffraction & dark-count QBER PLOB vs CNSA 2.0 link budget.
 *   3. Backward-compatible JSON envelope helpers (hardened with `crypto.timingSafeEqual`),
 *      OASIS SARIF 2.1.0 & OWASP CycloneDX 1.6 CBOM exporters.
 */

import crypto from 'node:crypto';
import {
  BPV7_BLOCK_TYPE,
  BPV7_CRC_TYPE,
  BPV7_PQC_DOMAINS,
  BPV7_VERSION,
  BPSEC_PQC_CONTEXT_ID,
  DTN_EPOCH_MS,
  crc16X25,
  crc32c,
  createLunaNetNodeIdentity,
  decodeEid,
  encodeEid,
  sealBpv7PqcBundle,
  unsealBpv7PqcBundle,
  verifyBpv7PqcBundle,
} from './bpv7.mjs';
import { decodeCbor, encodeCbor, encodeCborIndefiniteArray } from './cbor.mjs';

export const PACKAGE_VERSION = '1.1.0';

export const LUNANET_CONSTANTS = Object.freeze({
  EARTH_MOON_MEAN_KM: 384_400,
  WAVELENGTH_1550NM_M: 1550e-9,
  DEFAULT_QKD_REP_RATE_HZ: 1e9,
  DEFAULT_DARK_COUNT_RATE_HZ: 3_700, // ~3.7 kcps superconducting/InGaAs receiver dark counts
  DEFAULT_DETECTOR_GATE_SEC: 1e-9, // 1 ns gate window
  SHOR_PRESKILL_MAX_QBER: 0.11, // 11% asymptotic BB84 QBER cutoff
  ML_KEM_1024_BYTES: 3_136, // 1,568 pk + 1,568 ct (FIPS 203)
  ML_DSA_87_PK_BYTES: 2_592, // FIPS 204
  ML_DSA_87_SIG_BYTES: 4_627, // FIPS 204
  AES_256_GCM_TAG_BYTES: 16,
  BPV7_SUPERFRAME_BYTES: 262_144, // 256 KiB
  DOMAIN_SEPARATOR: 'SYZYGY-LUNANET-BPV7-PQC-V1',
  LNIS_SPEC: 'NASA LunaNet Interoperability Specification v5 (LNIS V005, Jan 2025)',
});

function roundTo(v, digits) {
  const f = 10 ** digits;
  return Math.round(v * f) / f;
}

function binaryEntropy(p) {
  if (p <= 0 || p >= 1) return 0;
  return -(p * Math.log2(p) + (1 - p) * Math.log2(1 - p));
}

function requirePositiveFinite(val, name) {
  const n = Number(val);
  if (!Number.isFinite(n) || n <= 0) {
    throw new RangeError(`Invalid ${name}: expected finite number > 0, got ${val}`);
  }
  return n;
}

/**
 * Computes Earth-Moon (or arbitrary space optical) far-field transmittance, PLOB repeaterless
 * QKD ceiling with physical dark-count QBER (Shor-Preskill 1 - 2*h2(Q)), and CNSA 2.0
 * ML-KEM-1024 + ML-DSA-87 + AES-256-GCM link overhead.
 */
export function computeCislunarPlobVsPqcBudget(opts = {}) {
  const distanceKm = requirePositiveFinite(opts.distanceKm ?? LUNANET_CONSTANTS.EARTH_MOON_MEAN_KM, 'distanceKm');
  const txApertureM = requirePositiveFinite(opts.txApertureM ?? 0.22, 'txApertureM');
  const rxApertureM = requirePositiveFinite(opts.rxApertureM ?? 1.0, 'rxApertureM');
  const sysEff = requirePositiveFinite(opts.sysEff ?? 0.25, 'sysEff');
  if (sysEff > 1.0) {
    throw new RangeError(`Invalid sysEff: expected value in (0, 1], got ${sysEff}`);
  }
  const rateGbps = requirePositiveFinite(opts.rateGbps ?? 0.26, 'rateGbps');
  const rekeySec = requirePositiveFinite(opts.rekeySec ?? 60, 'rekeySec');
  const repRateHz = requirePositiveFinite(opts.repRateHz ?? LUNANET_CONSTANTS.DEFAULT_QKD_REP_RATE_HZ, 'repRateHz');
  const darkCountHz = Number(opts.darkCountHz ?? LUNANET_CONSTANTS.DEFAULT_DARK_COUNT_RATE_HZ);
  if (!Number.isFinite(darkCountHz) || darkCountHz < 0) {
    throw new RangeError(`Invalid darkCountHz: expected finite number >= 0, got ${opts.darkCountHz}`);
  }

  const fresnel =
    (Math.PI * txApertureM * rxApertureM) /
    (4 * LUNANET_CONSTANTS.WAVELENGTH_1550NM_M * distanceKm * 1_000);
  const eta = Math.min(0.999999, sysEff * fresnel * fresnel);
  const channelLossDb = roundTo(10 * Math.log10(eta), 2);
  const plobPerMode = eta < 1e-4 ? eta / Math.LN2 : -Math.log2(1 - eta);
  const plobQkdZeroDarkBps = roundTo(plobPerMode * repRateHz, 2);

  // Physical dark-count QBER: signal clicks/s = eta * repRateHz, dark clicks/s = darkCountHz
  // Q_dark = 0.5 * darkCountHz / (eta * repRateHz + darkCountHz); Shor-Preskill rate factor = max(0, 1 - 2*h2(Q))
  const signalClickRateHz = eta * repRateHz;
  const darkCountQber =
    darkCountHz === 0
      ? 0
      : 0.5 * (darkCountHz / Math.max(1e-18, signalClickRateHz + darkCountHz));
  const shorPreskillFactor =
    darkCountQber >= LUNANET_CONSTANTS.SHOR_PRESKILL_MAX_QBER
      ? 0
      : Math.max(0, 1 - 2 * binaryEntropy(darkCountQber));
  const plobQkdWithDarkCountsBps = roundTo(plobQkdZeroDarkBps * shorPreskillFactor, 2);

  const handshakeBytes =
    LUNANET_CONSTANTS.ML_KEM_1024_BYTES +
    2 * (LUNANET_CONSTANTS.ML_DSA_87_PK_BYTES + LUNANET_CONSTANTS.ML_DSA_87_SIG_BYTES);
  const handshakeBits = handshakeBytes * 8;
  const hsFrac = handshakeBits / (rateGbps * 1e9 * rekeySec);
  const tagFrac =
    LUNANET_CONSTANTS.AES_256_GCM_TAG_BYTES / LUNANET_CONSTANTS.BPV7_SUPERFRAME_BYTES;
  const pqcOverheadPct = roundTo((hsFrac + tagFrac) * 100, 5);

  return {
    distanceKm,
    txApertureM,
    rxApertureM,
    sysEff,
    rateGbps,
    rekeySec,
    repRateHz,
    darkCountHz,
    eta,
    channelLossDb,
    darkCountQber: roundTo(darkCountQber, 6),
    shorPreskillCutoffExceeded: darkCountQber >= LUNANET_CONSTANTS.SHOR_PRESKILL_MAX_QBER,
    plobQkdZeroDarkBps,
    plobQkdWithDarkCountsBps,
    handshakeBytes,
    pqcOverheadPct,
    meetsSubPoint01PctOverhead: pqcOverheadPct < 0.01,
  };
}

/**
 * Computes canonical dual-hash commitment (SHA-512 || SHA3-512) bound to domain separator.
 */
export function dualCommitBuffer(buf, domain = LUNANET_CONSTANTS.DOMAIN_SEPARATOR) {
  const prefix = Buffer.from(`${domain}\n`, 'utf8');
  const payload = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  const sha512 = crypto.createHash('sha512').update(prefix).update(payload).digest('hex');
  const sha3_512 = crypto.createHash('sha3-512').update(prefix).update(payload).digest('hex');
  return {
    domain,
    sha512,
    sha3_512,
    combinedHex: `${sha512}${sha3_512}`,
  };
}

/**
 * Legacy v1.0-compatible JSON superframe helper (prefer `sealBpv7PqcBundle` for genuine binary RFC 9171/9172 + ML-KEM-1024/ML-DSA-87).
 */
export function encodeBpv7PqcSuperframeHeader({
  payload,
  sourceNode = 'dtn://lunanet-gateway-01/sc',
  destinationNode = 'dtn://esa-moonlight-lcns/ground',
  sessionKey32 = crypto.randomBytes(32),
  epochId = 1,
}) {
  const plainBuf = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload ?? ''), 'utf8');
  const keyBuf = Buffer.isBuffer(sessionKey32) ? sessionKey32 : Buffer.from(String(sessionKey32), 'hex');
  if (keyBuf.length !== 32) {
    throw new RangeError('sessionKey32 must be exactly 32 bytes');
  }
  const iv = crypto.randomBytes(12);
  const header = {
    protocol: 'CCSDS-USLP-BPV7-PQC/1.1-JSON-COMPAT',
    kemSuite: 'FIPS-203-ML-KEM-1024',
    sigSuite: 'FIPS-204-ML-DSA-87',
    aeadSuite: 'AES-256-GCM',
    sourceNode,
    destinationNode,
    epochId,
    payloadBytes: plainBuf.length,
    issuedAtIso: new Date().toISOString(),
  };
  const aad = Buffer.from(JSON.stringify(header), 'utf8');
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
  const authTag = cipher.getAuthTag();
  const commitment = dualCommitBuffer(Buffer.concat([aad, iv, ciphertext, authTag]));

  return {
    header,
    ivBase64: iv.toString('base64'),
    ciphertextBase64: ciphertext.toString('base64'),
    authTagBase64: authTag.toString('base64'),
    commitment,
    sessionKeyHex: keyBuf.toString('hex'),
  };
}

/**
 * Verifies dual-hash commitment (constant-time `crypto.timingSafeEqual`) and decrypts/authenticates
 * a v1.0-compatible JSON envelope with full malformed-input protection.
 */
export function verifyBpv7PqcFrameMetadata(envelope, sessionKey32) {
  if (
    !envelope ||
    typeof envelope !== 'object' ||
    !envelope.header ||
    typeof envelope.header !== 'object' ||
    !envelope.commitment ||
    typeof envelope.commitment.combinedHex !== 'string' ||
    typeof envelope.ivBase64 !== 'string' ||
    typeof envelope.ciphertextBase64 !== 'string' ||
    typeof envelope.authTagBase64 !== 'string'
  ) {
    return { valid: false, reason: 'MALFORMED_ENVELOPE' };
  }

  let keyBuf;
  try {
    keyBuf = Buffer.isBuffer(sessionKey32) ? sessionKey32 : Buffer.from(String(sessionKey32), 'hex');
  } catch {
    return { valid: false, reason: 'INVALID_SESSION_KEY' };
  }
  if (keyBuf.length !== 32) {
    return { valid: false, reason: 'INVALID_SESSION_KEY_LENGTH' };
  }

  const aad = Buffer.from(JSON.stringify(envelope.header), 'utf8');
  const iv = Buffer.from(envelope.ivBase64, 'base64');
  const ciphertext = Buffer.from(envelope.ciphertextBase64, 'base64');
  const authTag = Buffer.from(envelope.authTagBase64, 'base64');
  if (iv.length !== 12 || authTag.length !== 16) {
    return { valid: false, reason: 'MALFORMED_IV_OR_AUTH_TAG' };
  }

  const recomputed = dualCommitBuffer(Buffer.concat([aad, iv, ciphertext, authTag]));
  const a = Buffer.from(recomputed.combinedHex, 'utf8');
  const b = Buffer.from(envelope.commitment.combinedHex, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false, reason: 'DUAL_HASH_COMMITMENT_MISMATCH' };
  }

  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return {
      valid: true,
      plaintextUtf8: plaintext.toString('utf8'),
      payloadBytes: plaintext.length,
      commitmentVerified: true,
    };
  } catch {
    return { valid: false, reason: 'AEAD_TAG_VERIFICATION_FAILED' };
  }
}

// ============================================================================
// OASIS SARIF 2.1.0 & OWASP CycloneDX 1.6 CBOM Exporters
// ============================================================================

export function buildLunaNetSarif(verificationResult, targetLabel = 'bpv7-pqc-bundle') {
  const passed = Boolean(verificationResult?.valid);
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: '@syzygy-pqc/lunanet-bpv7-pqc',
            version: PACKAGE_VERSION,
            informationUri: 'https://syzygy-pqc.eu/?dealroom=commercial&pkg=lunanet-bpv7-pqc',
            rules: [
              {
                id: 'LUNANET-BPV7-001',
                name: 'Rfc9171Bpv7AndRfc9172BpsecPqcVerification',
                shortDescription: {
                  text: 'Verify RFC 9171 BPv7 binary CBOR framing, CRC, and RFC 9172 BPSec FIPS 203/204 protection',
                },
              },
            ],
          },
        },
        results: passed
          ? []
          : [
              {
                ruleId: 'LUNANET-BPV7-001',
                level: 'error',
                message: {
                  text: `BPv7/BPSec PQC verification failed on ${targetLabel}: ${verificationResult?.reason || 'UNKNOWN'}`,
                },
                locations: [{ physicalLocation: { artifactLocation: { uri: targetLabel } } }],
              },
            ],
      },
    ],
  };
}

export function buildLunaNetCbom() {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      component: {
        type: 'library',
        name: '@syzygy-pqc/lunanet-bpv7-pqc',
        version: PACKAGE_VERSION,
        licenses: [{ license: { id: 'Apache-2.0' } }],
      },
    },
    components: [
      {
        type: 'cryptographic-asset',
        name: 'ML-KEM-1024',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: { primitive: 'kem', parameterSetIdentifier: '1024', classicalSecurityLevel: 256, nistQuantumSecurityLevel: 5 },
        },
      },
      {
        type: 'cryptographic-asset',
        name: 'ML-DSA-87',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: { primitive: 'signature', parameterSetIdentifier: '87', classicalSecurityLevel: 256, nistQuantumSecurityLevel: 5 },
        },
      },
      {
        type: 'cryptographic-asset',
        name: 'AES-256-GCM',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: { primitive: 'ae', mode: 'gcm', parameterSetIdentifier: '256', classicalSecurityLevel: 256 },
        },
      },
      {
        type: 'cryptographic-asset',
        name: 'HKDF-SHA-512',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: { primitive: 'kdf', parameterSetIdentifier: '512' },
        },
      },
    ],
  };
}

export function runSelfTest() {
  const budget = computeCislunarPlobVsPqcBudget();
  if (budget.channelLossDb !== -76.77) {
    throw new Error(`Expected -76.77 dB cislunar loss, got ${budget.channelLossDb}`);
  }
  if (budget.plobQkdWithDarkCountsBps !== 0 || !budget.shorPreskillCutoffExceeded) {
    throw new Error(`Expected 0 bps dark-count QKD above 11% QBER cutoff, got ${budget.plobQkdWithDarkCountsBps}`);
  }
  if (!budget.meetsSubPoint01PctOverhead) {
    throw new Error(`Expected <0.01% PQC overhead, got ${budget.pqcOverheadPct}%`);
  }

  // Real binary RFC 9171 BPv7 + RFC 9172 BPSec ML-KEM-1024 + ML-DSA-87 round-trip!
  const sender = createLunaNetNodeIdentity({ nodeEid: 'dtn://lunanet-gateway-01/sc' });
  const recipient = createLunaNetNodeIdentity({ nodeEid: 'dtn://esa-moonlight-lcns/ground' });
  const sealed = sealBpv7PqcBundle({
    payload: 'LUNANET-EPHEMERIS-FRAME-2026-LNIS-V5',
    sourceEid: sender.nodeEid,
    destinationEid: recipient.nodeEid,
    recipientKemPublicKey: recipient.publicBundle.mlKem1024PublicKeyB64,
    senderDsaSecretKey: sender.privateBundle.mlDsa87SecretKeyB64,
  });
  const verified = verifyBpv7PqcBundle(sealed.bundleBytes, sender.publicBundle.mlDsa87PublicKeyB64);
  if (!verified.valid) {
    throw new Error(`Binary BPv7/BPSec BIB verify failed: ${verified.reason}`);
  }
  const unsealed = unsealBpv7PqcBundle(
    sealed.bundleBytes,
    recipient.privateBundle.mlKem1024SecretKeyB64,
    sender.publicBundle.mlDsa87PublicKeyB64,
  );
  if (!unsealed.valid || unsealed.plaintextUtf8 !== 'LUNANET-EPHEMERIS-FRAME-2026-LNIS-V5') {
    throw new Error(`Binary BPv7/BPSec BCB unseal failed: ${unsealed.reason}`);
  }
  return { ok: true, budget, sealed, verified, unsealed };
}

export {
  BPV7_BLOCK_TYPE,
  BPV7_CRC_TYPE,
  BPV7_PQC_DOMAINS,
  BPV7_VERSION,
  BPSEC_PQC_CONTEXT_ID,
  DTN_EPOCH_MS,
  crc16X25,
  crc32c,
  createLunaNetNodeIdentity,
  decodeCbor,
  decodeEid,
  encodeCbor,
  encodeCborIndefiniteArray,
  encodeEid,
  sealBpv7PqcBundle,
  unsealBpv7PqcBundle,
  verifyBpv7PqcBundle,
};

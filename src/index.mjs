/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/lunanet-bpv7-pqc — Core Library (Zero External Dependencies · Node 22+ ESM)
 *
 * Implements deterministic cislunar optical PLOB vs CNSA 2.0 (ML-KEM-1024 + ML-DSA-87 + AES-256-GCM)
 * link-overhead calculations and CCSDS USLP / DTN Bundle Protocol v7 (BPV7) authenticated
 * superframe commitment envelopes (SHA-512 || SHA3-512 + AES-256-GCM AEAD).
 */

import crypto from 'node:crypto';

export const LUNANET_CONSTANTS = Object.freeze({
  EARTH_MOON_MEAN_KM: 384_400,
  WAVELENGTH_1550NM_M: 1550e-9,
  ML_KEM_1024_BYTES: 3_136, // 1,568 pk + 1,568 ct (FIPS 203)
  ML_DSA_87_PK_BYTES: 2_592, // FIPS 204
  ML_DSA_87_SIG_BYTES: 4_627, // FIPS 204
  AES_256_GCM_TAG_BYTES: 16,
  BPV7_SUPERFRAME_BYTES: 262_144, // 256 KiB
  DOMAIN_SEPARATOR: 'SYZYGY-LUNANET-BPV7-PQC-V1',
});

function roundTo(v, digits) {
  const f = 10 ** digits;
  return Math.round(v * f) / f;
}

/**
 * Computes Earth-Moon (or arbitrary space optical) far-field transmittance, PLOB repeaterless
 * QKD secret-key ceiling, and CNSA 2.0 ML-KEM-1024 + ML-DSA-87 + AES-256-GCM link overhead.
 */
export function computeCislunarPlobVsPqcBudget(opts = {}) {
  const distanceKm = Number(opts.distanceKm ?? LUNANET_CONSTANTS.EARTH_MOON_MEAN_KM);
  const txApertureM = Number(opts.txApertureM ?? 0.22);
  const rxApertureM = Number(opts.rxApertureM ?? 1.0);
  const sysEff = Number(opts.sysEff ?? 0.25);
  const rateGbps = Number(opts.rateGbps ?? 0.26);
  const rekeySec = Number(opts.rekeySec ?? 60);

  const fresnel =
    (Math.PI * txApertureM * rxApertureM) /
    (4 * LUNANET_CONSTANTS.WAVELENGTH_1550NM_M * distanceKm * 1_000);
  const eta = Math.min(0.999999, sysEff * fresnel * fresnel);
  const channelLossDb = roundTo(10 * Math.log10(eta), 2);
  const plobPerMode = eta < 1e-4 ? eta / Math.LN2 : -Math.log2(1 - eta);
  const plobQkdZeroDarkBps = roundTo(plobPerMode * 1e9, 2);
  const plobQkdWithDarkCountsBps = plobQkdZeroDarkBps < 1_000 ? 0 : plobQkdZeroDarkBps;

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
    eta,
    channelLossDb,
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
 * Encodes an authenticated CCSDS USLP / DTN BPV7 PQC superframe envelope using AES-256-GCM
 * and CNSA 2.0 ML-KEM-1024 + ML-DSA-87 descriptor headers.
 */
export function encodeBpv7PqcSuperframeHeader({
  payload,
  sourceNode = 'dtn://lunanet-gateway-01/sc',
  destinationNode = 'dtn://esa-moonlight-lcns/ground',
  sessionKey32 = crypto.randomBytes(32),
  epochId = 1,
}) {
  const plainBuf = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), 'utf8');
  const iv = crypto.randomBytes(12);
  const header = {
    protocol: 'CCSDS-USLP-BPV7-PQC/1.0',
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
  const cipher = crypto.createCipheriv('aes-256-gcm', sessionKey32, iv);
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
    sessionKeyHex: sessionKey32.toString('hex'),
  };
}

/**
 * Verifies dual-hash commitment and decrypts/authenticates an encoded BPV7 PQC envelope.
 */
export function verifyBpv7PqcFrameMetadata(envelope, sessionKey32) {
  if (!envelope || !envelope.header || !envelope.commitment) {
    return { valid: false, reason: 'MALFORMED_ENVELOPE' };
  }
  const keyBuf = Buffer.isBuffer(sessionKey32)
    ? sessionKey32
    : Buffer.from(String(sessionKey32), 'hex');
  const aad = Buffer.from(JSON.stringify(envelope.header), 'utf8');
  const iv = Buffer.from(envelope.ivBase64, 'base64');
  const ciphertext = Buffer.from(envelope.ciphertextBase64, 'base64');
  const authTag = Buffer.from(envelope.authTagBase64, 'base64');

  const recomputed = dualCommitBuffer(Buffer.concat([aad, iv, ciphertext, authTag]));
  if (recomputed.combinedHex !== envelope.commitment.combinedHex) {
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

export function runSelfTest() {
  const budget = computeCislunarPlobVsPqcBudget();
  if (budget.channelLossDb !== -76.77) {
    throw new Error(`Expected -76.77 dB cislunar loss, got ${budget.channelLossDb}`);
  }
  if (budget.plobQkdWithDarkCountsBps !== 0) {
    throw new Error(`Expected 0 bps dark-count PLOB QKD, got ${budget.plobQkdWithDarkCountsBps}`);
  }
  if (!budget.meetsSubPoint01PctOverhead) {
    throw new Error(`Expected <0.01% PQC overhead, got ${budget.pqcOverheadPct}%`);
  }
  const key = crypto.randomBytes(32);
  const frame = encodeBpv7PqcSuperframeHeader({
    payload: 'LUNANET-EPHEMERIS-FRAME-2026',
    sessionKey32: key,
  });
  const verified = verifyBpv7PqcFrameMetadata(frame, key);
  if (!verified.valid || verified.plaintextUtf8 !== 'LUNANET-EPHEMERIS-FRAME-2026') {
    throw new Error('BPV7 PQC round-trip verification failed');
  }
  return { ok: true, budget, verified };
}

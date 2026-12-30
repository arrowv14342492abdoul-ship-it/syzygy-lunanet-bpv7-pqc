/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * RFC 9171 (BPv7) + RFC 9172 (BPSec) Binary Framing & Genuine FIPS 203/204 Post-Quantum Engine
 *
 * Standards Implemented:
 *   - RFC 8949 Deterministic CBOR + RFC 9171 §4.2.1 Indefinite-Length Bundle Array (`0x9F ... 0xFF`)
 *   - RFC 9171 §4.2.1 CRC-16 X-25 (`poly 0x8408`) & CRC-32C Castagnoli (`poly 0x82F63B78`)
 *   - RFC 9171 §4.2.5 Endpoint IDs (`dtn:` scheme 1, `ipn:` scheme 2) & DTN 2000-01-01 Epoch Timestamps
 *   - RFC 9172 BPSec Abstract Security Blocks:
 *       * Block Type 12 (`BCB`): FIPS 203 `ML-KEM-1024` + `HKDF-SHA-512` + `AES-256-GCM` (contextId `-203`)
 *       * Block Type 11 (`BIB`): FIPS 204 `ML-DSA-87` over canonical binary CBOR IPPT (contextId `-204`)
 *     (Negative security context IDs are strictly in RFC 9172 §3.10 private/experimental space,
 *      cleanly distinguished from RFC 9173 classical contexts 1=BIB-HMAC-SHA2 and 2=BCB-AES-GCM.)
 *   - NASA LunaNet Interoperability Specification v5 (LNIS V005, Jan 2025) BPv7/BPSec alignment.
 */

import crypto from 'node:crypto';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { decodeCbor, encodeCbor, encodeCborIndefiniteArray } from './cbor.mjs';

export const BPV7_VERSION = 7;
export const DTN_EPOCH_MS = Date.UTC(2000, 0, 1, 0, 0, 0);

export const BPV7_CRC_TYPE = Object.freeze({
  NONE: 0,
  CRC16_X25: 1,
  CRC32C: 2,
});

export const BPV7_BLOCK_TYPE = Object.freeze({
  PAYLOAD: 1,
  PREVIOUS_NODE: 6,
  BUNDLE_AGE: 7,
  HOP_COUNT: 10,
  BPSEC_BIB: 11, // RFC 9172 Block Integrity Block
  BPSEC_BCB: 12, // RFC 9172 Block Confidentiality Block
});

export const BPSEC_PQC_CONTEXT_ID = Object.freeze({
  // RFC 9172 §3.10 negative private/experimental context IDs (distinct from RFC 9173 IDs 1 & 2)
  ML_KEM_1024_AES_256_GCM: -203,
  ML_DSA_87_INTEGRITY: -204,
});

export const BPV7_PQC_DOMAINS = Object.freeze({
  BCB_HKDF_INFO: 'SYZYGY-LUNANET-BPV7-BCB-MLKEM1024-AES256GCM-V1',
  BIB_IPPT_PREFIX: 'SYZYGY-LUNANET-BPV7-BIB-MLDSA87-IPPT-V1',
});

// ============================================================================
// RFC 9171 §4.2.1 CRC-16 X-25 & CRC-32C (Castagnoli)
// ============================================================================

const CRC16_X25_TABLE = (() => {
  const table = new Uint16Array(256);
  for (let i = 0; i < 256; i += 1) {
    let crc = i;
    for (let b = 0; b < 8; b += 1) {
      crc = crc & 1 ? (crc >>> 1) ^ 0x8408 : crc >>> 1;
    }
    table[i] = crc & 0xffff;
  }
  return table;
})();

const CRC32C_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let crc = i;
    for (let b = 0; b < 8; b += 1) {
      crc = crc & 1 ? (crc >>> 1) ^ 0x82f63b78 : crc >>> 1;
    }
    table[i] = crc >>> 0;
  }
  return table;
})();

/** RFC 9171 CRC-16/X-25 (`"123456789"` -> `0x906e`), returned as 2-byte big-endian Buffer. */
export function crc16X25(bytes) {
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
  let crc = 0xffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc = ((crc >>> 8) ^ CRC16_X25_TABLE[(crc ^ buf[i]) & 0xff]) & 0xffff;
  }
  crc = (crc ^ 0xffff) & 0xffff;
  const out = Buffer.alloc(2);
  out.writeUInt16BE(crc, 0);
  return out;
}

/** RFC 9171 CRC-32C Castagnoli (`"123456789"` -> `0xe3069283`), returned as 4-byte big-endian Buffer. */
export function crc32c(bytes) {
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc = (crc >>> 8) ^ CRC32C_TABLE[(crc ^ buf[i]) & 0xff];
  }
  crc = (crc ^ 0xffffffff) >>> 0;
  const out = Buffer.alloc(4);
  out.writeUInt32BE(crc, 0);
  return out;
}

function computeBlockCrc(blockArrWithoutRealCrc, crcType) {
  if (crcType === BPV7_CRC_TYPE.NONE) return null;
  const zeroBuf = Buffer.alloc(crcType === BPV7_CRC_TYPE.CRC16_X25 ? 2 : 4, 0);
  const cborWithZero = encodeCbor([...blockArrWithoutRealCrc, zeroBuf]);
  return crcType === BPV7_CRC_TYPE.CRC16_X25 ? crc16X25(cborWithZero) : crc32c(cborWithZero);
}

function verifyBlockCrc(blockArr, crcType) {
  if (crcType === BPV7_CRC_TYPE.NONE) return true;
  if (crcType !== BPV7_CRC_TYPE.CRC16_X25 && crcType !== BPV7_CRC_TYPE.CRC32C) return false;
  const expectedLen = crcType === BPV7_CRC_TYPE.CRC16_X25 ? 2 : 4;
  const suppliedCrc = blockArr[blockArr.length - 1];
  if (!Buffer.isBuffer(suppliedCrc) || suppliedCrc.length !== expectedLen) return false;
  const recomputed = computeBlockCrc(blockArr.slice(0, -1), crcType);
  return Boolean(recomputed && crypto.timingSafeEqual(recomputed, suppliedCrc));
}

// ============================================================================
// RFC 9171 §4.2.5 Endpoint Identifier (EID) Encoding & Decoding
// ============================================================================

export function encodeEid(uri) {
  const s = String(uri || '').trim();
  if (s === 'dtn:none') return [1, 0];
  if (s.startsWith('dtn:')) {
    const ssp = s.slice(4);
    if (!ssp || ssp.length > 256) throw new Error(`Invalid dtn EID: "${uri}"`);
    return [1, ssp];
  }
  if (s.startsWith('ipn:')) {
    const m = /^ipn:(\d+)\.(\d+)$/.exec(s);
    if (!m) throw new Error(`Invalid ipn EID: "${uri}" (expected ipn:<node>.<service>)`);
    return [2, [Number(m[1]), Number(m[2])]];
  }
  throw new Error(`Unsupported BPv7 EID scheme: "${uri}" (expected dtn: or ipn:)`);
}

export function decodeEid(eidArr) {
  if (!Array.isArray(eidArr) || eidArr.length !== 2) {
    throw new Error('Malformed RFC 9171 EID tuple');
  }
  const [scheme, ssp] = eidArr;
  if (scheme === 1) {
    if (ssp === 0) return 'dtn:none';
    if (typeof ssp === 'string' && ssp.length > 0) return `dtn:${ssp}`;
    throw new Error('Malformed dtn: EID SSP');
  }
  if (scheme === 2) {
    if (Array.isArray(ssp) && ssp.length === 2 && Number.isInteger(ssp[0]) && Number.isInteger(ssp[1])) {
      return `ipn:${ssp[0]}.${ssp[1]}`;
    }
    throw new Error('Malformed ipn: EID SSP');
  }
  throw new Error(`Unsupported RFC 9171 EID scheme code: ${scheme}`);
}

// ============================================================================
// Real FIPS 203 ML-KEM-1024 + FIPS 204 ML-DSA-87 LunaNet Node Identity
// ============================================================================

export function createLunaNetNodeIdentity(options = {}) {
  const nodeEid = String(options.nodeEid || 'dtn://lunanet-gateway-01/sc');
  // Validate EID syntax immediately
  encodeEid(nodeEid);

  const kemSeed64 = options.kemSeed64
    ? new Uint8Array(options.kemSeed64)
    : new Uint8Array(crypto.randomBytes(64));
  const dsaSeed32 = options.dsaSeed32
    ? new Uint8Array(options.dsaSeed32)
    : new Uint8Array(crypto.randomBytes(32));
  if (kemSeed64.length !== 64) throw new Error('ML-KEM-1024 seed must be 64 bytes');
  if (dsaSeed32.length !== 32) throw new Error('ML-DSA-87 seed must be 32 bytes');

  const kem = ml_kem1024.keygen(kemSeed64);
  const dsa = ml_dsa87.keygen(dsaSeed32);
  const fingerprintSha256 = crypto
    .createHash('sha256')
    .update(Buffer.from(kem.publicKey))
    .update(Buffer.from(dsa.publicKey))
    .digest('hex');

  return {
    schemaVersion: 'syzygy-lunanet-node-identity.v1',
    nodeEid,
    fingerprintSha256,
    createdAtIso: new Date().toISOString(),
    publicBundle: {
      nodeEid,
      fingerprintSha256,
      mlKem1024PublicKeyB64: Buffer.from(kem.publicKey).toString('base64'),
      mlDsa87PublicKeyB64: Buffer.from(dsa.publicKey).toString('base64'),
      mlKem1024PublicKeyBytes: kem.publicKey.length,
      mlDsa87PublicKeyBytes: dsa.publicKey.length,
    },
    privateBundle: {
      nodeEid,
      fingerprintSha256,
      mlKem1024SecretKeyB64: Buffer.from(kem.secretKey).toString('base64'),
      mlDsa87SecretKeyB64: Buffer.from(dsa.secretKey).toString('base64'),
      mlKem1024PublicKeyB64: Buffer.from(kem.publicKey).toString('base64'),
      mlDsa87PublicKeyB64: Buffer.from(dsa.publicKey).toString('base64'),
    },
  };
}

function toKeyBytes(raw, expectedLen, label) {
  let bytes;
  if (raw instanceof Uint8Array) {
    bytes = new Uint8Array(raw);
  } else if (typeof raw === 'string' && raw.trim()) {
    bytes = new Uint8Array(Buffer.from(raw.trim(), 'base64'));
  } else {
    throw new Error(`Missing or invalid ${label}`);
  }
  if (bytes.length !== expectedLen) {
    throw new Error(`Invalid ${label} length: expected ${expectedLen} B, got ${bytes.length} B`);
  }
  return bytes;
}

function deriveBcbAes256Key(sharedSecret, salt32, primaryBlockCbor) {
  const info = Buffer.concat([
    Buffer.from(BPV7_PQC_DOMAINS.BCB_HKDF_INFO, 'utf8'),
    primaryBlockCbor,
  ]);
  return Buffer.from(crypto.hkdfSync('sha512', Buffer.from(sharedSecret), salt32, info, 32));
}

function buildBibIppt(primaryBlockCbor, bcbBlockCbor, payloadBlockCbor) {
  return new Uint8Array(
    Buffer.concat([
      Buffer.from(BPV7_PQC_DOMAINS.BIB_IPPT_PREFIX, 'utf8'),
      primaryBlockCbor,
      bcbBlockCbor,
      payloadBlockCbor,
    ]),
  );
}

// ============================================================================
// Seal / Verify / Unseal Genuine Binary RFC 9171 BPv7 + RFC 9172 BPSec Bundles
// ============================================================================

/**
 * Encodes a genuine binary RFC 9171 BPv7 + RFC 9172 BPSec bundle (`0x9F ... 0xFF`) protected by:
 *   - Real FIPS 203 `ML-KEM-1024` + `HKDF-SHA-512` + `AES-256-GCM` in BPSec BCB (block type 12)
 *   - Real FIPS 204 `ML-DSA-87` over binary CBOR blocks in BPSec BIB (block type 11)
 *   - RFC 9171 CRC-32C (default) or CRC-16 X-25 on Primary and all Canonical blocks.
 */
export function sealBpv7PqcBundle({
  payload,
  sourceEid = 'dtn://lunanet-gateway-01/sc',
  destinationEid = 'dtn://esa-moonlight-lcns/ground',
  reportToEid = 'dtn:none',
  lifetimeMs = 86_400_000,
  sequenceNumber = 1,
  crcType = BPV7_CRC_TYPE.CRC32C,
  recipientKemPublicKey,
  senderDsaSecretKey,
}) {
  if (crcType !== BPV7_CRC_TYPE.CRC16_X25 && crcType !== BPV7_CRC_TYPE.CRC32C) {
    throw new Error('BPv7 sealing requires crcType 1 (CRC-16 X-25) or 2 (CRC-32C)');
  }
  const plainBuf = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload ?? ''), 'utf8');
  const kemPub = toKeyBytes(recipientKemPublicKey, 1568, 'recipient ML-KEM-1024 public key');
  const dsaSec = toKeyBytes(senderDsaSecretKey, 4896, 'sender ML-DSA-87 secret key');

  const dtnTimestampMs = Math.max(0, Date.now() - DTN_EPOCH_MS);
  const srcEidArr = encodeEid(sourceEid);
  const dstEidArr = encodeEid(destinationEid);
  const rptEidArr = encodeEid(reportToEid);

  // 1. RFC 9171 Primary Block (block number 0)
  const primaryBase = [
    BPV7_VERSION,
    0, // bundle processing control flags
    crcType,
    dstEidArr,
    srcEidArr,
    rptEidArr,
    [dtnTimestampMs, Math.max(0, Math.floor(Number(sequenceNumber) || 1))],
    Math.max(1000, Math.floor(Number(lifetimeMs) || 86_400_000)),
  ];
  const primaryCrc = computeBlockCrc(primaryBase, crcType);
  const primaryBlock = [...primaryBase, primaryCrc];
  const primaryCbor = encodeCbor(primaryBlock);

  // 2. Real FIPS 203 ML-KEM-1024 Encapsulation -> HKDF-SHA-512 -> AES-256-GCM Payload Encryption
  const { cipherText: kemCipherText, sharedSecret } = ml_kem1024.encapsulate(kemPub);
  const salt32 = crypto.randomBytes(32);
  const iv12 = crypto.randomBytes(12);
  const aesKey = deriveBcbAes256Key(sharedSecret, salt32, primaryCbor);

  const bcbAad = Buffer.concat([
    Buffer.from('RFC9172-BCB-AAD-V1:', 'utf8'),
    primaryCbor,
    Buffer.from(kemCipherText),
    salt32,
  ]);
  const cipher = crypto.createCipheriv('aes-256-gcm', aesKey, iv12);
  cipher.setAAD(bcbAad);
  const ciphertext = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
  const authTag16 = cipher.getAuthTag();
  // Zero transient symmetric key material
  aesKey.fill(0);

  // 3. RFC 9171 Payload Block (block type 1, block number 1) holding BCB-encrypted ciphertext
  const payloadBase = [BPV7_BLOCK_TYPE.PAYLOAD, 1, 0, crcType, ciphertext];
  const payloadBlock = [...payloadBase, computeBlockCrc(payloadBase, crcType)];
  const payloadCbor = encodeCbor(payloadBlock);

  // 4. RFC 9172 BPSec BCB (block type 12, block number 2) — Abstract Security Block (ASB)
  // ASB fields: [targets, contextId, contextFlags, securitySource, contextParms, results]
  const bcbAsb = [
    [1], // targets: Payload Block #1
    BPSEC_PQC_CONTEXT_ID.ML_KEM_1024_AES_256_GCM,
    1, // context flags: bit 0 = parameters present
    srcEidArr,
    [
      [1, Buffer.from(kemCipherText)],
      [2, iv12],
      [3, salt32],
    ],
    [[1, [[1, authTag16]]]],
  ];
  const bcbData = encodeCbor(bcbAsb);
  const bcbBase = [BPV7_BLOCK_TYPE.BPSEC_BCB, 2, 0, crcType, bcbData];
  const bcbBlock = [...bcbBase, computeBlockCrc(bcbBase, crcType)];
  const bcbCbor = encodeCbor(bcbBlock);

  // 5. Real FIPS 204 ML-DSA-87 Signature in RFC 9172 BPSec BIB (block type 11, block number 3)
  const ippt = buildBibIppt(primaryCbor, bcbCbor, payloadCbor);
  const mlDsaSig = ml_dsa87.sign(ippt, dsaSec);
  const sha512Hex = crypto.createHash('sha512').update(ippt).digest('hex');
  const sha3Hex = crypto.createHash('sha3-512').update(ippt).digest('hex');

  const bibAsb = [
    [0, 1, 2], // targets: Primary #0, Payload #1, BCB #2
    BPSEC_PQC_CONTEXT_ID.ML_DSA_87_INTEGRITY,
    1,
    srcEidArr,
    [
      [1, Buffer.from(sha512Hex, 'hex')],
      [2, Buffer.from(sha3Hex, 'hex')],
    ],
    [[0, [[1, Buffer.from(mlDsaSig)]]]],
  ];
  const bibData = encodeCbor(bibAsb);
  const bibBase = [BPV7_BLOCK_TYPE.BPSEC_BIB, 3, 0, crcType, bibData];
  const bibBlock = [...bibBase, computeBlockCrc(bibBase, crcType)];

  // 6. RFC 9171 §4.2.1 Indefinite-Length CBOR Array (0x9F [Primary, BCB, BIB, Payload] 0xFF)
  // Per RFC 9171 §4.3.1, Payload Block MUST be the LAST block in the bundle!
  const bundleBytes = encodeCborIndefiniteArray([primaryBlock, bcbBlock, bibBlock, payloadBlock]);

  return {
    bundleBytes,
    bundleBase64: bundleBytes.toString('base64'),
    bundleSizeBytes: bundleBytes.length,
    rfc9171PrimaryBlockBytes: primaryCbor.length,
    kemCipherTextBytes: kemCipherText.length,
    mlDsa87SignatureBytes: mlDsaSig.length,
    crcType,
    sourceEid,
    destinationEid,
    reportToEid,
    dtnTimestampMs,
    lifetimeMs,
    dualCommitmentHex: `${sha512Hex}${sha3Hex}`,
  };
}

function parseAndValidateBundleStructure(bundleInput) {
  const bytes = Buffer.isBuffer(bundleInput)
    ? bundleInput
    : bundleInput instanceof Uint8Array
      ? Buffer.from(bundleInput)
      : typeof bundleInput === 'string'
        ? Buffer.from(bundleInput.trim(), 'base64')
        : null;
  if (!bytes || bytes.length < 16) {
    return { ok: false, reason: 'EMPTY_OR_TRUNCATED_BUNDLE' };
  }
  // RFC 9171 §4.2.1 mandates indefinite-length CBOR array framing (0x9F ... 0xFF)
  if (bytes[0] !== 0x9f || bytes[bytes.length - 1] !== 0xff) {
    return { ok: false, reason: 'RFC9171_MISSING_INDEFINITE_CBOR_ARRAY_FRAMING' };
  }

  let blocks;
  try {
    blocks = decodeCbor(bytes);
  } catch (err) {
    return { ok: false, reason: `CBOR_DECODE_ERROR:${err instanceof Error ? err.message : String(err)}` };
  }
  if (!Array.isArray(blocks) || blocks.length < 2) {
    return { ok: false, reason: 'RFC9171_INSUFFICIENT_BLOCKS' };
  }

  const primaryBlock = blocks[0];
  if (!Array.isArray(primaryBlock) || primaryBlock.length < 8 || primaryBlock[0] !== BPV7_VERSION) {
    return { ok: false, reason: 'RFC9171_INVALID_PRIMARY_BLOCK_OR_VERSION' };
  }
  const primaryCrcType = primaryBlock[2];
  if (!verifyBlockCrc(primaryBlock, primaryCrcType)) {
    return { ok: false, reason: 'RFC9171_PRIMARY_BLOCK_CRC_MISMATCH' };
  }

  const lastBlock = blocks[blocks.length - 1];
  if (!Array.isArray(lastBlock) || lastBlock[0] !== BPV7_BLOCK_TYPE.PAYLOAD) {
    return { ok: false, reason: 'RFC9171_PAYLOAD_BLOCK_MUST_BE_LAST' };
  }

  let payloadBlock = null;
  let bcbBlock = null;
  let bibBlock = null;
  for (let i = 1; i < blocks.length; i += 1) {
    const blk = blocks[i];
    if (!Array.isArray(blk) || blk.length < 5) {
      return { ok: false, reason: `RFC9171_MALFORMED_CANONICAL_BLOCK_${i}` };
    }
    if (!verifyBlockCrc(blk, blk[3])) {
      return { ok: false, reason: `RFC9171_BLOCK_${blk[1]}_CRC_MISMATCH` };
    }
    if (blk[0] === BPV7_BLOCK_TYPE.PAYLOAD) payloadBlock = blk;
    else if (blk[0] === BPV7_BLOCK_TYPE.BPSEC_BCB) bcbBlock = blk;
    else if (blk[0] === BPV7_BLOCK_TYPE.BPSEC_BIB) bibBlock = blk;
  }

  if (!payloadBlock || !bcbBlock || !bibBlock) {
    return { ok: false, reason: 'RFC9172_MISSING_REQUIRED_BPSEC_BCB_OR_BIB_BLOCK' };
  }

  let sourceEid;
  let destinationEid;
  let reportToEid;
  try {
    destinationEid = decodeEid(primaryBlock[3]);
    sourceEid = decodeEid(primaryBlock[4]);
    reportToEid = decodeEid(primaryBlock[5]);
  } catch (err) {
    return { ok: false, reason: `RFC9171_INVALID_EID:${err instanceof Error ? err.message : String(err)}` };
  }

  return {
    ok: true,
    bytes,
    primaryBlock,
    payloadBlock,
    bcbBlock,
    bibBlock,
    sourceEid,
    destinationEid,
    reportToEid,
    crcType: primaryCrcType,
    dtnTimestampMs: Array.isArray(primaryBlock[6]) ? primaryBlock[6][0] : 0,
    sequenceNumber: Array.isArray(primaryBlock[6]) ? primaryBlock[6][1] : 0,
    lifetimeMs: primaryBlock[7],
  };
}

/**
 * Publicly verifies a binary RFC 9171 BPv7 + RFC 9172 BPSec bundle:
 *   1. Strict RFC 8949 CBOR + RFC 9171 indefinite-array framing & block CRC-16/CRC-32C checks
 *   2. Constant-time SHA-512 || SHA3-512 digest verification
 *   3. Real FIPS 204 `ML-DSA-87` signature verification on the BPSec BIB (no secret key needed!).
 */
export function verifyBpv7PqcBundle(bundleInput, senderDsaPublicKey) {
  const parsed = parseAndValidateBundleStructure(bundleInput);
  if (!parsed.ok) {
    return { valid: false, reason: parsed.reason, checks: { cborAndCrcValid: false, bibMlDsa87Valid: false } };
  }

  let dsaPub;
  try {
    dsaPub = toKeyBytes(senderDsaPublicKey, 2592, 'sender ML-DSA-87 public key');
  } catch (err) {
    return { valid: false, reason: err instanceof Error ? err.message : String(err), checks: { cborAndCrcValid: true, bibMlDsa87Valid: false } };
  }

  let bibAsb;
  try {
    bibAsb = decodeCbor(parsed.bibBlock[4]);
  } catch {
    return { valid: false, reason: 'RFC9172_BIB_ASB_DECODE_FAILED', checks: { cborAndCrcValid: true, bibMlDsa87Valid: false } };
  }
  if (!Array.isArray(bibAsb) || bibAsb.length < 6 || bibAsb[1] !== BPSEC_PQC_CONTEXT_ID.ML_DSA_87_INTEGRITY) {
    return { valid: false, reason: 'RFC9172_UNSUPPORTED_BIB_CONTEXT', checks: { cborAndCrcValid: true, bibMlDsa87Valid: false } };
  }

  const primaryCbor = encodeCbor(parsed.primaryBlock);
  const bcbCbor = encodeCbor(parsed.bcbBlock);
  const payloadCbor = encodeCbor(parsed.payloadBlock);
  const ippt = buildBibIppt(primaryCbor, bcbCbor, payloadCbor);

  // Constant-time dual-hash check from BIB parameters
  const bibParms = Array.isArray(bibAsb[4]) ? bibAsb[4] : [];
  const pSha512 = bibParms.find((p) => Array.isArray(p) && p[0] === 1)?.[1];
  const pSha3 = bibParms.find((p) => Array.isArray(p) && p[0] === 2)?.[1];
  const calcSha512 = crypto.createHash('sha512').update(ippt).digest();
  const calcSha3 = crypto.createHash('sha3-512').update(ippt).digest();
  const digestMatch =
    Buffer.isBuffer(pSha512) &&
    Buffer.isBuffer(pSha3) &&
    pSha512.length === 64 &&
    pSha3.length === 64 &&
    crypto.timingSafeEqual(pSha512, calcSha512) &&
    crypto.timingSafeEqual(pSha3, calcSha3);
  if (!digestMatch) {
    return { valid: false, reason: 'BIB_DUAL_HASH_MISMATCH', checks: { cborAndCrcValid: true, bibMlDsa87Valid: false } };
  }

  const sigBuf = bibAsb[5]?.[0]?.[1]?.[0]?.[1];
  if (!Buffer.isBuffer(sigBuf) || sigBuf.length !== 4627) {
    return { valid: false, reason: 'BIB_MALFORMED_ML_DSA_87_SIGNATURE', checks: { cborAndCrcValid: true, bibMlDsa87Valid: false } };
  }
  const mlDsaValid = ml_dsa87.verify(new Uint8Array(sigBuf), ippt, dsaPub);
  if (!mlDsaValid) {
    return { valid: false, reason: 'BIB_ML_DSA_87_SIGNATURE_INVALID', checks: { cborAndCrcValid: true, bibMlDsa87Valid: false } };
  }

  return {
    valid: true,
    reason: 'VERIFIED_RFC9171_RFC9172_PQC',
    checks: { cborAndCrcValid: true, dualDigestValid: true, bibMlDsa87Valid: true },
    metadata: {
      bpv7Version: BPV7_VERSION,
      sourceEid: parsed.sourceEid,
      destinationEid: parsed.destinationEid,
      reportToEid: parsed.reportToEid,
      crcType: parsed.crcType,
      dtnTimestampMs: parsed.dtnTimestampMs,
      sequenceNumber: parsed.sequenceNumber,
      lifetimeMs: parsed.lifetimeMs,
      bundleSizeBytes: parsed.bytes.length,
    },
  };
}

/**
 * Verifies BPSec BIB (optional when `senderDsaPublicKey` supplied, REQUIRED by default when provided)
 * and decrypts the BPSec BCB + Payload Block using real FIPS 203 `ML-KEM-1024` decapsulation +
 * `HKDF-SHA-512` + `AES-256-GCM`.
 */
export function unsealBpv7PqcBundle(bundleInput, recipientKemSecretKey, senderDsaPublicKey = null) {
  let bibVerified = false;
  if (senderDsaPublicKey) {
    const v = verifyBpv7PqcBundle(bundleInput, senderDsaPublicKey);
    if (!v.valid) {
      return { valid: false, reason: v.reason, bibVerified: false };
    }
    bibVerified = true;
  }

  const parsed = parseAndValidateBundleStructure(bundleInput);
  if (!parsed.ok) {
    return { valid: false, reason: parsed.reason, bibVerified };
  }

  let kemSec;
  try {
    kemSec = toKeyBytes(recipientKemSecretKey, 3168, 'recipient ML-KEM-1024 secret key');
  } catch (err) {
    return { valid: false, reason: err instanceof Error ? err.message : String(err), bibVerified };
  }

  let bcbAsb;
  try {
    bcbAsb = decodeCbor(parsed.bcbBlock[4]);
  } catch {
    return { valid: false, reason: 'RFC9172_BCB_ASB_DECODE_FAILED', bibVerified };
  }
  if (!Array.isArray(bcbAsb) || bcbAsb.length < 6 || bcbAsb[1] !== BPSEC_PQC_CONTEXT_ID.ML_KEM_1024_AES_256_GCM) {
    return { valid: false, reason: 'RFC9172_UNSUPPORTED_BCB_CONTEXT', bibVerified };
  }

  const parms = Array.isArray(bcbAsb[4]) ? bcbAsb[4] : [];
  const kemCtBuf = parms.find((p) => Array.isArray(p) && p[0] === 1)?.[1];
  const iv12 = parms.find((p) => Array.isArray(p) && p[0] === 2)?.[1];
  const salt32 = parms.find((p) => Array.isArray(p) && p[0] === 3)?.[1];
  const authTag16 = bcbAsb[5]?.[0]?.[1]?.[0]?.[1];
  const ciphertext = parsed.payloadBlock[4];

  if (
    !Buffer.isBuffer(kemCtBuf) ||
    kemCtBuf.length !== 1568 ||
    !Buffer.isBuffer(iv12) ||
    iv12.length !== 12 ||
    !Buffer.isBuffer(salt32) ||
    salt32.length !== 32 ||
    !Buffer.isBuffer(authTag16) ||
    authTag16.length !== 16 ||
    !Buffer.isBuffer(ciphertext)
  ) {
    return { valid: false, reason: 'RFC9172_BCB_MALFORMED_PARAMETERS', bibVerified };
  }

  const primaryCbor = encodeCbor(parsed.primaryBlock);
  const sharedSecret = ml_kem1024.decapsulate(new Uint8Array(kemCtBuf), kemSec);
  const aesKey = deriveBcbAes256Key(sharedSecret, salt32, primaryCbor);
  const bcbAad = Buffer.concat([
    Buffer.from('RFC9172-BCB-AAD-V1:', 'utf8'),
    primaryCbor,
    kemCtBuf,
    salt32,
  ]);

  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, iv12);
    decipher.setAAD(bcbAad);
    decipher.setAuthTag(authTag16);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return {
      valid: true,
      reason: 'UNSEALED_RFC9171_RFC9172_PQC',
      bibVerified,
      plaintext,
      plaintextUtf8: plaintext.toString('utf8'),
      payloadBytes: plaintext.length,
      metadata: {
        bpv7Version: BPV7_VERSION,
        sourceEid: parsed.sourceEid,
        destinationEid: parsed.destinationEid,
        reportToEid: parsed.reportToEid,
        crcType: parsed.crcType,
        dtnTimestampMs: parsed.dtnTimestampMs,
        sequenceNumber: parsed.sequenceNumber,
        lifetimeMs: parsed.lifetimeMs,
      },
    };
  } catch {
    return { valid: false, reason: 'BCB_AEAD_TAG_OR_KEM_KEY_VERIFICATION_FAILED', bibVerified };
  } finally {
    aesKey.fill(0);
  }
}

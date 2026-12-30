import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  BPV7_CRC_TYPE,
  BPV7_VERSION,
  PACKAGE_VERSION,
  buildLunaNetCbom,
  buildLunaNetSarif,
  computeCislunarPlobVsPqcBudget,
  crc16X25,
  crc32c,
  createLunaNetNodeIdentity,
  decodeCbor,
  decodeEid,
  dualCommitBuffer,
  encodeBpv7PqcSuperframeHeader,
  encodeCbor,
  encodeCborIndefiniteArray,
  encodeEid,
  runSelfTest,
  sealBpv7PqcBundle,
  unsealBpv7PqcBundle,
  verifyBpv7PqcBundle,
  verifyBpv7PqcFrameMetadata,
} from '../src/index.mjs';

const BIN = path.resolve(import.meta.dirname, '..', 'bin', 'lunanet-bpv7-pqc.mjs');

// --- 1. RFC 8949 Deterministic CBOR Codec Tests (8 tests) ---
test('CBOR encodes and decodes unsigned ints across 1/2/4/8-byte boundaries', () => {
  for (const n of [0, 1, 23, 24, 255, 256, 65535, 65536, 0xffffffff, 9_007_199_254_740_991]) {
    const enc = encodeCbor(n);
    assert.equal(decodeCbor(enc), n);
  }
});

test('CBOR encodes and decodes negative integers including BPSec private context IDs -203/-204', () => {
  for (const n of [-1, -24, -25, -203, -204, -65536, -1_000_000]) {
    assert.equal(decodeCbor(encodeCbor(n)), n);
  }
});

test('CBOR encodes and decodes byte strings, UTF-8 text strings, booleans, null, and float64', () => {
  const bytes = Buffer.from([0xde, 0xad, 0xbe, 0xef]);
  assert.deepEqual(decodeCbor(encodeCbor(bytes)), bytes);
  assert.equal(decodeCbor(encodeCbor('dtn://lunanet-01/sc')), 'dtn://lunanet-01/sc');
  assert.equal(decodeCbor(encodeCbor(true)), true);
  assert.equal(decodeCbor(encodeCbor(false)), false);
  assert.equal(decodeCbor(encodeCbor(null)), null);
  assert.equal(decodeCbor(encodeCbor(3.141592653589793)), 3.141592653589793);
});

test('CBOR supports RFC 9171 indefinite-length arrays (0x9F ... 0xFF)', () => {
  const enc = encodeCborIndefiniteArray([7, [1, '//a/b'], Buffer.from('hi')]);
  assert.equal(enc[0], 0x9f);
  assert.equal(enc[enc.length - 1], 0xff);
  const dec = decodeCbor(enc);
  assert.equal(dec[0], 7);
  assert.deepEqual(dec[1], [1, '//a/b']);
  assert.equal(dec[2].toString('utf8'), 'hi');
});

test('CBOR canonical map sorting produces identical bytes regardless of key insertion order', () => {
  const a = encodeCbor({ z: 1, aa: 2, b: 3 });
  const b = encodeCbor({ b: 3, z: 1, aa: 2 });
  assert.deepEqual(a, b);
});

test('CBOR decoder rejects truncated buffer, trailing garbage, non-finite float, and invalid UTF-8', () => {
  const good = encodeCbor('hello-lunanet');
  assert.throws(() => decodeCbor(good.subarray(0, 4)), /truncated/i);
  assert.throws(() => decodeCbor(Buffer.concat([good, Buffer.from([0x00])])), /trailing garbage/i);
  assert.throws(() => encodeCbor(Number.NaN), /Non-finite/);
  assert.throws(() => encodeCbor(Number.POSITIVE_INFINITY), /Non-finite/);
  // Invalid UTF-8 byte sequence inside text string (major 3, len 2, 0xff 0xfe)
  assert.throws(() => decodeCbor(Buffer.from([0x62, 0xff, 0xfe])));
});

test('CBOR decoder rejects empty input and excessive nesting depth (>32)', () => {
  assert.throws(() => decodeCbor(Buffer.alloc(0)), /non-empty/i);
  let nested = 1;
  for (let i = 0; i < 40; i += 1) nested = [nested];
  assert.throws(() => encodeCbor(nested), /depth/i);
});

test('CBOR encodes and decodes BigInt uint64 values cleanly', () => {
  const big = 0x123456789abcdef0n;
  assert.equal(decodeCbor(encodeCbor(big)), big);
});

// --- 2. RFC 9171 Checksums & EID Tests (5 tests) ---
test('RFC 9171 CRC-16/X-25 matches official check vector "123456789" -> 0x906e', () => {
  assert.equal(crc16X25(Buffer.from('123456789', 'ascii')).toString('hex'), '906e');
});

test('RFC 9171 CRC-32C Castagnoli matches official check vector "123456789" -> 0xe3069283', () => {
  assert.equal(crc32c(Buffer.from('123456789', 'ascii')).toString('hex'), 'e3069283');
});

test('RFC 9171 EID codec handles dtn:none, dtn:// URI, and ipn:node.service accurately', () => {
  assert.deepEqual(encodeEid('dtn:none'), [1, 0]);
  assert.equal(decodeEid([1, 0]), 'dtn:none');
  assert.deepEqual(encodeEid('dtn://lunanet-gateway-01/sc'), [1, '//lunanet-gateway-01/sc']);
  assert.equal(decodeEid([1, '//lunanet-gateway-01/sc']), 'dtn://lunanet-gateway-01/sc');
  assert.deepEqual(encodeEid('ipn:42.7'), [2, [42, 7]]);
  assert.equal(decodeEid([2, [42, 7]]), 'ipn:42.7');
});

test('RFC 9171 EID codec rejects invalid schemes and malformed ipn syntax', () => {
  assert.throws(() => encodeEid('https://evil.example'), /Unsupported BPv7 EID/);
  assert.throws(() => encodeEid('ipn:abc.1'), /Invalid ipn EID/);
  assert.throws(() => decodeEid([99, 'bad']), /Unsupported RFC 9171 EID scheme/);
});

// --- 3. Real FIPS 203 ML-KEM-1024 + FIPS 204 ML-DSA-87 RFC 9171/9172 Binary Bundle Tests (10 tests) ---
const senderId = createLunaNetNodeIdentity({
  nodeEid: 'dtn://lunanet-gateway-01/sc',
  kemSeed64: new Uint8Array(64).fill(0x11),
  dsaSeed32: new Uint8Array(32).fill(0x22),
});
const recipientId = createLunaNetNodeIdentity({
  nodeEid: 'ipn:101.1',
  kemSeed64: new Uint8Array(64).fill(0x33),
  dsaSeed32: new Uint8Array(32).fill(0x44),
});

test('Node identity generates genuine FIPS 203 ML-KEM-1024 (1,568 B pk) & FIPS 204 ML-DSA-87 (2,592 B pk)', () => {
  assert.equal(senderId.publicBundle.mlKem1024PublicKeyBytes, 1568);
  assert.equal(senderId.publicBundle.mlDsa87PublicKeyBytes, 2592);
  assert.equal(senderId.fingerprintSha256.length, 64);
});

test('sealBpv7PqcBundle produces genuine RFC 9171 binary CBOR (0x9F...0xFF) with CRC-32C & real PQC sizes', () => {
  const sealed = sealBpv7PqcBundle({
    payload: 'ARTEMIS-IV-PNT-EPHEMERIS-DELTA',
    sourceEid: senderId.nodeEid,
    destinationEid: recipientId.nodeEid,
    recipientKemPublicKey: recipientId.publicBundle.mlKem1024PublicKeyB64,
    senderDsaSecretKey: senderId.privateBundle.mlDsa87SecretKeyB64,
  });
  assert.equal(sealed.bundleBytes[0], 0x9f);
  assert.equal(sealed.bundleBytes[sealed.bundleBytes.length - 1], 0xff);
  assert.equal(sealed.kemCipherTextBytes, 1568);
  assert.equal(sealed.mlDsa87SignatureBytes, 4627);
  const blocks = decodeCbor(sealed.bundleBytes);
  assert.equal(blocks.length, 4); // Primary, BCB, BIB, Payload
  assert.equal(blocks[0][0], BPV7_VERSION);
  assert.equal(blocks[1][0], 12); // BPSec BCB
  assert.equal(blocks[2][0], 11); // BPSec BIB
  assert.equal(blocks[3][0], 1); // Payload MUST be last per RFC 9171 §4.3.1
});

test('verifyBpv7PqcBundle verifies BIB publicly without recipient private key and unsealBpv7PqcBundle recovers exact plaintext', () => {
  const sealed = sealBpv7PqcBundle({
    payload: 'MOONLIGHT-LCNS-CLOCK-BIAS-1.8NS',
    sourceEid: senderId.nodeEid,
    destinationEid: recipientId.nodeEid,
    recipientKemPublicKey: recipientId.publicBundle.mlKem1024PublicKeyB64,
    senderDsaSecretKey: senderId.privateBundle.mlDsa87SecretKeyB64,
  });
  const pubVer = verifyBpv7PqcBundle(sealed.bundleBytes, senderId.publicBundle.mlDsa87PublicKeyB64);
  assert.equal(pubVer.valid, true);
  assert.equal(pubVer.checks.bibMlDsa87Valid, true);
  assert.equal(pubVer.metadata.destinationEid, 'ipn:101.1');

  const dec = unsealBpv7PqcBundle(
    sealed.bundleBytes,
    recipientId.privateBundle.mlKem1024SecretKeyB64,
    senderId.publicBundle.mlDsa87PublicKeyB64,
  );
  assert.equal(dec.valid, true);
  assert.equal(dec.bibVerified, true);
  assert.equal(dec.plaintextUtf8, 'MOONLIGHT-LCNS-CLOCK-BIAS-1.8NS');
});

test('sealBpv7PqcBundle works identically with RFC 9171 CRC-16/X-25 (crcType=1)', () => {
  const sealed = sealBpv7PqcBundle({
    payload: 'CRC16-CISLUNAR-TEST',
    sourceEid: senderId.nodeEid,
    destinationEid: recipientId.nodeEid,
    crcType: BPV7_CRC_TYPE.CRC16_X25,
    recipientKemPublicKey: recipientId.publicBundle.mlKem1024PublicKeyB64,
    senderDsaSecretKey: senderId.privateBundle.mlDsa87SecretKeyB64,
  });
  const dec = unsealBpv7PqcBundle(
    sealed.bundleBytes,
    recipientId.privateBundle.mlKem1024SecretKeyB64,
    senderId.publicBundle.mlDsa87PublicKeyB64,
  );
  assert.equal(dec.valid, true);
  assert.equal(dec.metadata.crcType, 1);
  assert.equal(dec.plaintextUtf8, 'CRC16-CISLUNAR-TEST');
});

test('1-byte flip in Primary Block is immediately rejected by CRC check', () => {
  const sealed = sealBpv7PqcBundle({
    payload: 'TAMPER-PRIMARY',
    recipientKemPublicKey: recipientId.publicBundle.mlKem1024PublicKeyB64,
    senderDsaSecretKey: senderId.privateBundle.mlDsa87SecretKeyB64,
  });
  const mutated = Buffer.from(sealed.bundleBytes);
  mutated[6] ^= 0x01;
  const res = verifyBpv7PqcBundle(mutated, senderId.publicBundle.mlDsa87PublicKeyB64);
  assert.equal(res.valid, false);
});

test('1-byte flip in encrypted Payload Block is rejected by both CRC and BIB/BCB', () => {
  const sealed = sealBpv7PqcBundle({
    payload: 'TAMPER-PAYLOAD-DATA-1234567890',
    recipientKemPublicKey: recipientId.publicBundle.mlKem1024PublicKeyB64,
    senderDsaSecretKey: senderId.privateBundle.mlDsa87SecretKeyB64,
  });
  const mutated = Buffer.from(sealed.bundleBytes);
  mutated[mutated.length - 12] ^= 0x80;
  const v = verifyBpv7PqcBundle(mutated, senderId.publicBundle.mlDsa87PublicKeyB64);
  assert.equal(v.valid, false);
  const u = unsealBpv7PqcBundle(mutated, recipientId.privateBundle.mlKem1024SecretKeyB64);
  assert.equal(u.valid, false);
});

test('verifyBpv7PqcBundle rejects wrong sender ML-DSA-87 public key', () => {
  const sealed = sealBpv7PqcBundle({
    payload: 'WRONG-SENDER-KEY',
    recipientKemPublicKey: recipientId.publicBundle.mlKem1024PublicKeyB64,
    senderDsaSecretKey: senderId.privateBundle.mlDsa87SecretKeyB64,
  });
  const res = verifyBpv7PqcBundle(sealed.bundleBytes, recipientId.publicBundle.mlDsa87PublicKeyB64);
  assert.equal(res.valid, false);
  assert.equal(res.reason, 'BIB_ML_DSA_87_SIGNATURE_INVALID');
});

test('unsealBpv7PqcBundle rejects wrong recipient ML-KEM-1024 secret key (implicit rejection -> AEAD failure)', () => {
  const sealed = sealBpv7PqcBundle({
    payload: 'WRONG-RECIPIENT-KEM',
    recipientKemPublicKey: recipientId.publicBundle.mlKem1024PublicKeyB64,
    senderDsaSecretKey: senderId.privateBundle.mlDsa87SecretKeyB64,
  });
  const res = unsealBpv7PqcBundle(sealed.bundleBytes, senderId.privateBundle.mlKem1024SecretKeyB64);
  assert.equal(res.valid, false);
  assert.equal(res.reason, 'BCB_AEAD_TAG_OR_KEM_KEY_VERIFICATION_FAILED');
});

test('verifyBpv7PqcBundle rejects non-indefinite CBOR array and empty/garbage inputs', () => {
  const definite = encodeCbor([[7, 0, 0, [1, 0], [1, 0], [1, 0], [0, 0], 1000]]);
  assert.equal(verifyBpv7PqcBundle(definite, senderId.publicBundle.mlDsa87PublicKeyB64).reason, 'RFC9171_MISSING_INDEFINITE_CBOR_ARRAY_FRAMING');
  assert.equal(verifyBpv7PqcBundle(Buffer.from([0x9f, 0x01, 0xff]), senderId.publicBundle.mlDsa87PublicKeyB64).valid, false);
});

test('sealBpv7PqcBundle rejects invalid key sizes cleanly', () => {
  assert.throws(
    () =>
      sealBpv7PqcBundle({
        payload: 'x',
        recipientKemPublicKey: new Uint8Array(16),
        senderDsaSecretKey: senderId.privateBundle.mlDsa87SecretKeyB64,
      }),
    /Invalid recipient ML-KEM-1024 public key length/,
  );
});

// --- 4. Physics PLOB vs QBER Dark-Count Budget & Input Validation Tests (5 tests) ---
test('cislunar 384,400 km PLOB vs CNSA 2.0 ML-KEM-1024 + ML-DSA-87 link budget with physical dark-count QBER', () => {
  const b260 = computeCislunarPlobVsPqcBudget({ rateGbps: 0.26, rekeySec: 60 });
  assert.equal(b260.channelLossDb, -76.77);
  assert.equal(b260.plobQkdZeroDarkBps, 30.33);
  assert.ok(b260.darkCountQber > 0.49); // ~49.8% >> 11% Shor-Preskill cutoff
  assert.equal(b260.shorPreskillCutoffExceeded, true);
  assert.equal(b260.plobQkdWithDarkCountsBps, 0);
  assert.equal(b260.pqcOverheadPct, 0.007);
  assert.equal(b260.meetsSubPoint01PctOverhead, true);

  const b10g = computeCislunarPlobVsPqcBudget({ rateGbps: 10.0, rekeySec: 60 });
  assert.equal(b10g.pqcOverheadPct, 0.00613);
  assert.equal(b10g.meetsSubPoint01PctOverhead, true);
});

test('zero dark counts preserves positive QKD ceiling while high dark counts force 0 bps via Shor-Preskill', () => {
  const ideal = computeCislunarPlobVsPqcBudget({ darkCountHz: 0 });
  assert.equal(ideal.darkCountQber, 0);
  assert.equal(ideal.plobQkdWithDarkCountsBps, ideal.plobQkdZeroDarkBps);
  const shortLink = computeCislunarPlobVsPqcBudget({ distanceKm: 500, darkCountHz: 100 });
  assert.equal(shortLink.shorPreskillCutoffExceeded, false);
  assert.ok(shortLink.plobQkdWithDarkCountsBps > 0);
});

test('computeCislunarPlobVsPqcBudget rejects 0, negative, NaN, and >1 sysEff inputs (no Infinity->null)', () => {
  assert.throws(() => computeCislunarPlobVsPqcBudget({ distanceKm: 0 }), RangeError);
  assert.throws(() => computeCislunarPlobVsPqcBudget({ rateGbps: 0 }), RangeError);
  assert.throws(() => computeCislunarPlobVsPqcBudget({ rekeySec: -5 }), RangeError);
  assert.throws(() => computeCislunarPlobVsPqcBudget({ distanceKm: Number.NaN }), RangeError);
  assert.throws(() => computeCislunarPlobVsPqcBudget({ sysEff: 1.5 }), RangeError);
  assert.throws(() => computeCislunarPlobVsPqcBudget({ darkCountHz: -1 }), RangeError);
});

// --- 5. Hardened v1.0-Compat Envelope, SARIF 2.1.0, CycloneDX 1.6 CBOM & Selftest (5 tests) ---
test('v1.0-compat superframe round-trip, tamper rejection & malformed envelope safety (no uncaught crash)', () => {
  const key = crypto.randomBytes(32);
  const frame = encodeBpv7PqcSuperframeHeader({ payload: 'COMPAT-TEST', sessionKey32: key });
  const ok = verifyBpv7PqcFrameMetadata(frame, key);
  assert.equal(ok.valid, true);
  assert.equal(ok.plaintextUtf8, 'COMPAT-TEST');

  const tampered = { ...frame, header: { ...frame.header, epochId: 999 } };
  assert.equal(verifyBpv7PqcFrameMetadata(tampered, key).reason, 'DUAL_HASH_COMMITMENT_MISMATCH');

  // Regression for P1 crash audit finding (missing ivBase64 must return structured error, never throw)
  const malformed = verifyBpv7PqcFrameMetadata({ header: {}, commitment: { combinedHex: 'aa' } }, key);
  assert.equal(malformed.valid, false);
  assert.equal(malformed.reason, 'MALFORMED_ENVELOPE');
});

test('dualCommitBuffer produces 256-hex-char SHA-512||SHA3-512 commitment', () => {
  const c = dualCommitBuffer(Buffer.from('payload'));
  assert.equal(c.sha512.length, 128);
  assert.equal(c.sha3_512.length, 128);
  assert.equal(c.combinedHex.length, 256);
});

test('buildLunaNetSarif produces valid OASIS SARIF 2.1.0 for both pass and fail verdicts', () => {
  const passSarif = buildLunaNetSarif({ valid: true }, 'ok.bpv7');
  assert.equal(passSarif.version, '2.1.0');
  assert.equal(passSarif.runs[0].results.length, 0);
  const failSarif = buildLunaNetSarif({ valid: false, reason: 'BIB_ML_DSA_87_SIGNATURE_INVALID' }, 'bad.bpv7');
  assert.equal(failSarif.runs[0].results.length, 1);
  assert.equal(failSarif.runs[0].results[0].ruleId, 'LUNANET-BPV7-001');
});

test('buildLunaNetCbom produces valid OWASP CycloneDX 1.6 CBOM listing ML-KEM-1024 & ML-DSA-87', () => {
  const cbom = buildLunaNetCbom();
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  assert.equal(cbom.metadata.component.version, PACKAGE_VERSION);
  const names = cbom.components.map((c) => c.name);
  assert.ok(names.includes('ML-KEM-1024'));
  assert.ok(names.includes('ML-DSA-87'));
});

test('built-in runSelfTest exercises real binary RFC 9171/9172 ML-KEM-1024 + ML-DSA-87 round-trip', () => {
  const res = runSelfTest();
  assert.equal(res.ok, true);
  assert.equal(res.verified.valid, true);
  assert.equal(res.unsealed.valid, true);
});

// --- 6. End-to-End CLI Tests (keygen -> seal -> verify -> unseal -> SARIF/CBOM -> invalid budget) (4 tests) ---
test('CLI end-to-end keygen -> seal -> verify -> unseal recovers exact payload bytes', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-lunanet-cli-'));
  try {
    const sPub = path.join(tmpDir, 'sender.pub.json');
    const sPriv = path.join(tmpDir, 'sender.priv.json');
    const rPub = path.join(tmpDir, 'recip.pub.json');
    const rPriv = path.join(tmpDir, 'recip.priv.json');
    const payloadFile = path.join(tmpDir, 'in.txt');
    const bundleFile = path.join(tmpDir, 'frame.bpv7');
    const outFile = path.join(tmpDir, 'recovered.txt');

    fs.writeFileSync(payloadFile, 'CLI-ROUNDTRIP-LUNANET-LNIS-V5', 'utf8');
    execFileSync(process.execPath, [BIN, 'keygen', '--eid', 'dtn://sc/1', '--out-pub', sPub, '--out-priv', sPriv]);
    execFileSync(process.execPath, [BIN, 'keygen', '--eid', 'ipn:7.1', '--out-pub', rPub, '--out-priv', rPriv]);
    execFileSync(process.execPath, [
      BIN, 'seal', '--payload', payloadFile, '--recipient-pub', rPub, '--sender-priv', sPriv, '--out', bundleFile,
    ]);

    const verifyJson = JSON.parse(
      execFileSync(process.execPath, [BIN, 'verify', '--bundle', bundleFile, '--sender-pub', sPub, '--json'], { encoding: 'utf8' }),
    );
    assert.equal(verifyJson.valid, true);

    execFileSync(process.execPath, [
      BIN, 'unseal', '--bundle', bundleFile, '--recipient-priv', rPriv, '--sender-pub', sPub, '--out', outFile,
    ]);
    assert.equal(fs.readFileSync(outFile, 'utf8'), 'CLI-ROUNDTRIP-LUNANET-LNIS-V5');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI selftest --sarif and --cbom emit valid JSON reports cleanly', () => {
  const sarif = JSON.parse(execFileSync(process.execPath, [BIN, 'selftest', '--sarif'], { encoding: 'utf8' }));
  assert.equal(sarif.version, '2.1.0');
  const cbom = JSON.parse(execFileSync(process.execPath, [BIN, 'selftest', '--cbom'], { encoding: 'utf8' }));
  assert.equal(cbom.specVersion, '1.6');
});

test('CLI budget rejects 0 distance / 0 rate with non-zero exit code (no null/Infinity)', () => {
  assert.throws(() => {
    execFileSync(process.execPath, [BIN, 'budget', '--distance-km', '0', '--rate-gbps', '0'], { stdio: 'pipe' });
  });
});

test('CLI seal without pre-generated keys emits decryptable ephemeral keys via --out-keys', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-lunanet-eph-'));
  try {
    const pIn = path.join(tmpDir, 'msg.txt');
    const bOut = path.join(tmpDir, 'frame.bpv7');
    const kOut = path.join(tmpDir, 'eph.json');
    fs.writeFileSync(pIn, 'EPHEMERAL-OK', 'utf8');
    execFileSync(process.execPath, [BIN, 'seal', '--payload', pIn, '--out', bOut, '--out-keys', kOut]);
    const unsealJson = JSON.parse(
      execFileSync(process.execPath, [BIN, 'unseal', '--bundle', bOut, '--recipient-priv', kOut, '--sender-pub', kOut], {
        encoding: 'utf8',
      }),
    );
    assert.equal(unsealJson.ok, true);
    assert.equal(unsealJson.plaintextUtf8, 'EPHEMERAL-OK');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

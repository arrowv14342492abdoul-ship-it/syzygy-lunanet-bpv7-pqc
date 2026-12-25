import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import {
  computeCislunarPlobVsPqcBudget,
  encodeBpv7PqcSuperframeHeader,
  runSelfTest,
  verifyBpv7PqcFrameMetadata,
} from '../src/index.mjs';

test('cislunar 384,400 km PLOB vs CNSA 2.0 ML-KEM-1024 + ML-DSA-87 link budget', () => {
  const b260 = computeCislunarPlobVsPqcBudget({ rateGbps: 0.26, rekeySec: 60 });
  assert.equal(b260.channelLossDb, -76.77);
  assert.equal(b260.plobQkdZeroDarkBps, 30.33);
  assert.equal(b260.plobQkdWithDarkCountsBps, 0);
  assert.equal(b260.pqcOverheadPct, 0.007);
  assert.equal(b260.meetsSubPoint01PctOverhead, true);

  const b10g = computeCislunarPlobVsPqcBudget({ rateGbps: 10.0, rekeySec: 60 });
  assert.equal(b10g.pqcOverheadPct, 0.00613);
  assert.equal(b10g.meetsSubPoint01PctOverhead, true);
});

test('BPV7 PQC superframe seal, verify & tamper detection', () => {
  const key = crypto.randomBytes(32);
  const frame = encodeBpv7PqcSuperframeHeader({
    payload: JSON.stringify({ svId: 'MOONLIGHT-LCNS-02', clockBiasNs: 1.8 }),
    sessionKey32: key,
  });
  const ok = verifyBpv7PqcFrameMetadata(frame, key);
  assert.equal(ok.valid, true);
  assert.match(ok.plaintextUtf8, /MOONLIGHT-LCNS-02/);

  const tampered = {
    ...frame,
    header: { ...frame.header, epochId: 999 },
  };
  const bad = verifyBpv7PqcFrameMetadata(tampered, key);
  assert.equal(bad.valid, false);
  assert.equal(bad.reason, 'DUAL_HASH_COMMITMENT_MISMATCH');
});

test('built-in selftest passes cleanly', () => {
  const res = runSelfTest();
  assert.equal(res.ok, true);
});

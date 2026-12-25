#!/usr/bin/env node
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * CLI for @syzygy-pqc/lunanet-bpv7-pqc
 * Commands:
 *   lunanet-bpv7-pqc budget [--distance-km 384400] [--rate-gbps 0.26] [--rekey-sec 60]
 *   lunanet-bpv7-pqc seal --payload <file> [--out <bundle.json>]
 *   lunanet-bpv7-pqc selftest
 */

import fs from 'node:fs';
import {
  computeCislunarPlobVsPqcBudget,
  encodeBpv7PqcSuperframeHeader,
  runSelfTest,
} from '../src/index.mjs';

function parseArg(args, flag, fallback) {
  const idx = args.indexOf(flag);
  if (idx >= 0 && idx + 1 < args.length) return args[idx + 1];
  return fallback;
}

const args = process.argv.slice(2);
const cmd = args[0] ?? 'selftest';

if (cmd === 'budget') {
  const budget = computeCislunarPlobVsPqcBudget({
    distanceKm: Number(parseArg(args, '--distance-km', '384400')),
    rateGbps: Number(parseArg(args, '--rate-gbps', '0.26')),
    rekeySec: Number(parseArg(args, '--rekey-sec', '60')),
  });
  console.log(JSON.stringify(budget, null, 2));
} else if (cmd === 'seal') {
  const payloadPath = parseArg(args, '--payload', '');
  if (!payloadPath) {
    console.error('Usage: lunanet-bpv7-pqc seal --payload <file> [--out <bundle.json>]');
    process.exit(2);
  }
  const payload = fs.readFileSync(payloadPath);
  const frame = encodeBpv7PqcSuperframeHeader({ payload });
  const outPath = parseArg(args, '--out', '');
  const { sessionKeyHex: _omit, ...publicBundle } = frame;
  const output = JSON.stringify(publicBundle, null, 2);
  if (outPath) {
    fs.writeFileSync(outPath, output, 'utf8');
    console.log(`Sealed BPV7 PQC bundle written to ${outPath}`);
  } else {
    console.log(output);
  }
} else if (cmd === 'selftest') {
  const res = runSelfTest();
  console.log(
    JSON.stringify(
      {
        ok: res.ok,
        channelLossDb: res.budget.channelLossDb,
        plobQkdWithDarkCountsBps: res.budget.plobQkdWithDarkCountsBps,
        pqcOverheadPct: res.budget.pqcOverheadPct,
        roundTripVerified: res.verified.valid,
      },
      null,
      2,
    ),
  );
} else {
  console.error(`Unknown command: ${cmd}. Use budget | seal | selftest.`);
  process.exit(2);
}

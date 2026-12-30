# `@syzygy-pqc/lunanet-bpv7-pqc`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Flunanet-bpv7-pqc?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/lunanet-bpv7-pqc)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=lunanet-bpv7-pqc&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

Zero-dependency Apache-2.0 (`€0 Forever`) CCSDS USLP / DTN Bundle Protocol v7 (BPV7) Post-Quantum Optical Relay Framing SDK & CLI for NASA LunaNet and ESA Moonlight `0.26–10 Gbps` optical links.

## Why PQC Beats Repeaterless Cislunar QKD
At `384,400 km` (`1550 nm`, `0.22 m` Tx, `1.0 m` Rx, `25%` system efficiency), diffraction loss is **`-76.77 dB`**, capping ideal dark-count-free PLOB QKD at `30.33 bps` (`0 bps` after realistic `~3.7 kcps` dark counts). Mutual-authenticated **FIPS 203 `ML-KEM-1024` + FIPS 204 `ML-DSA-87` + AES-256-GCM** incurs **`0.00700%` (`<0.01%`)** overhead at `0.26 Gbps` (`0.00613%` at `10 Gbps`) with zero trusted-node exposure.

## Quickstart
```bash
node bin/lunanet-bpv7-pqc.mjs selftest
node bin/lunanet-bpv7-pqc.mjs budget --distance-km 384400 --rate-gbps 0.26 --rekey-sec 60
node --test test/lunanetBpv7Pqc.test.mjs
```

Licensed under **Apache-2.0** by **Syzygy Holdings B.V.** (Netherlands) & **Syzygy Defense, Inc.** (United States, standalone entities).

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF / CycloneDX CBOM | **€0 Forever** | `yarn add @syzygy-pqc/lunanet-bpv7-pqc` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €349/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=lunanet-bpv7-pqc&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Enterprise Suite (`SYZ-LUNANET-PQC SaaS`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=lunanet-bpv7-pqc&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/dual-pqc-sign`) | **Micro-metered** | [`dual-pqc-sign`](https://syzygy-pqc.eu/api/x402/invoke/dual-pqc-sign) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->

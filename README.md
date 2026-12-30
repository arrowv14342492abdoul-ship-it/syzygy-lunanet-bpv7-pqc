# `@syzygy-pqc/lunanet-bpv7-pqc`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Flunanet-bpv7-pqc?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/lunanet-bpv7-pqc)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=lunanet-bpv7-pqc&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

Apache-2.0 (`€0 Forever`) **RFC 9171 (BPv7)** + **RFC 9172 (BPSec)** + **RFC 8949 CBOR** Post-Quantum Optical Relay Framing SDK & CLI aligned with **NASA LunaNet Interoperability Specification v5 (`LNIS V005`, Jan 2025)** and ESA Moonlight `0.26–10 Gbps` cislunar optical links.

## Cryptographic Stack & Honest Dependencies
- **Minimal Dependencies (1 Audited Package):** Depends **strictly** on `@noble/post-quantum` (`^0.8.0`, audited pure-JS NIST FIPS 203/204 primitives) + Node.js `>=22` built-in `node:crypto`.
- **Genuine RFC 8949 CBOR & RFC 9171 BPv7 Wire Framing:** Encodes and decodes binary indefinite-length CBOR arrays (`0x9F ... 0xFF`), Primary Block (`version=7`, `[scheme, ssp]` `dtn:`/`ipn:` EIDs, DTN 2000-01-01 epoch timestamps, RFC 9171 CRC-16 X-25 & CRC-32C Castagnoli), and Canonical Payload Blocks.
- **Genuine RFC 9172 BPSec Post-Quantum Blocks (Private Context IDs `-203` / `-204` per RFC 9172 §3.10):**
  - **BCB (Block Type `12`):** Real **FIPS 203 `ML-KEM-1024`** encapsulation (`1,568 B` ciphertext) → `HKDF-SHA-512` key derivation bound to Primary Block CBOR → `AES-256-GCM` payload confidentiality.
  - **BIB (Block Type `11`):** Real **FIPS 204 `ML-DSA-87`** (`4,627 B` signature) + constant-time `SHA-512 || SHA3-512` commitment over the canonical binary CBOR Integrity-Protected Plaintext (`IPPT`).

## Why PQC Beats Repeaterless Cislunar QKD
At `384,400 km` (`1550 nm`, `0.22 m` Tx, `1.0 m` Rx, `25%` system efficiency), diffraction loss is **`-76.77 dB`**, capping ideal dark-count-free PLOB QKD at `30.33 bps` (`1 GHz` clock). Under realistic `3.7 kcps` detector dark counts, physical QBER hits **`49.8%` (`>> 11%` Shor-Preskill cutoff)**, driving net QKD secret-key rate to **`0 bps`**. Mutual-authenticated **FIPS 203 `ML-KEM-1024` + FIPS 204 `ML-DSA-87` + AES-256-GCM** incurs **`0.00700%` (`<0.01%`)** overhead at `0.26 Gbps` (`0.00613%` at `10 Gbps`) with zero trusted-node exposure.

## Quickstart
```bash
yarn add @syzygy-pqc/lunanet-bpv7-pqc

# Generate real FIPS 203 ML-KEM-1024 + FIPS 204 ML-DSA-87 LunaNet node identity
node bin/lunanet-bpv7-pqc.mjs keygen --eid dtn://lunanet-gateway-01/sc --out-pub sender.pub.json --out-priv sender.priv.json
node bin/lunanet-bpv7-pqc.mjs keygen --eid dtn://esa-moonlight-lcns/ground --out-pub ground.pub.json --out-priv ground.priv.json

# Seal binary RFC 9171 BPv7 + RFC 9172 BPSec bundle, verify BIB publicly, and unseal BCB plaintext
node bin/lunanet-bpv7-pqc.mjs seal --payload telemetry.bin --recipient-pub ground.pub.json --sender-priv sender.priv.json --out frame.bpv7
node bin/lunanet-bpv7-pqc.mjs verify --bundle frame.bpv7 --sender-pub sender.pub.json --sarif
node bin/lunanet-bpv7-pqc.mjs unseal --bundle frame.bpv7 --recipient-priv ground.priv.json --sender-pub sender.pub.json --out recovered.bin

# Run link budget, selftest, SARIF 2.1.0, CycloneDX 1.6 CBOM & test suite
node bin/lunanet-bpv7-pqc.mjs budget --distance-km 384400 --rate-gbps 0.26 --rekey-sec 60 --dark-count-hz 3700
node bin/lunanet-bpv7-pqc.mjs selftest --cbom
node --test test/lunanetBpv7Pqc.test.mjs
```

Licensed under **Apache-2.0** by **Syzygy Holdings B.V.** (Netherlands) & **Syzygy Defense, Inc.** (United States, standalone entities).

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions (`action.yml`), SARIF 2.1.0 / CycloneDX 1.6 CBOM | **€0 Forever** | `yarn add @syzygy-pqc/lunanet-bpv7-pqc` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €349/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=lunanet-bpv7-pqc&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Enterprise Suite (`SYZ-LUNANET-PQC SaaS`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=lunanet-bpv7-pqc&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/dual-pqc-sign`) | **Micro-metered** | [`dual-pqc-sign`](https://syzygy-pqc.eu/api/x402/invoke/dual-pqc-sign) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->

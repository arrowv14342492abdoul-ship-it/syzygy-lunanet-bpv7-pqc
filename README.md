# `@syzygy-pqc/lunanet-bpv7-pqc`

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

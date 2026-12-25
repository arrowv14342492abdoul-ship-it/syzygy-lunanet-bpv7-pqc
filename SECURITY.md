# Security Policy — `@syzygy-pqc/lunanet-bpv7-pqc`

- Zero external runtime dependencies; executes strictly on Node.js >=22 built-in `node:crypto`.
- Never log or serialize raw `sessionKeyHex` onto network wire bundles (`bin/lunanet-bpv7-pqc.mjs seal` strips session key material automatically).
- Report security findings via GitHub Security Advisories for the owning standalone entity (`Syzygy Holdings B.V.` EU / `Syzygy Defense, Inc.` US).

# Security Policy — `@syzygy-pqc/lunanet-bpv7-pqc`

## Supported Versions
| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.1.x` | Yes | Genuine RFC 8949 CBOR, RFC 9171 BPv7, RFC 9172 BPSec (`ML-KEM-1024` + `ML-DSA-87` + `HKDF-SHA-512` + `AES-256-GCM`) |
| `< 1.1` | No | Upgrade to `1.1.0` or later |

## Cryptographic & Supply-Chain Guarantees
- **Minimal Dependency Footprint (1 Audited Package):** Depends strictly on `@noble/post-quantum` (`^0.8.0`) for NIST FIPS 203 (`ML-KEM-1024`) and FIPS 204 (`ML-DSA-87`) plus Node.js `>=22` built-in `node:crypto` (`HKDF-SHA-512`, `AES-256-GCM`, `SHA-512`, `SHA3-512`, `timingSafeEqual`).
- **Constant-Time Verification:** All CRC, dual-hash commitment, and metadata comparisons execute via `crypto.timingSafeEqual`.
- **Transient Symmetric Key Zeroing:** Derived AES-256-GCM content-encryption keys are zeroed in memory immediately after sealing/unsealing; private keys are written with `0o600` permissions when saved via CLI.
- **Vulnerability Disclosure:** Report security findings privately via GitHub Security Advisories at `https://github.com/arrowv14342492abdoul-ship-it/syzygy-lunanet-bpv7-pqc/security/advisories/new` or `security@syzygy-pqc.eu` for the owning standalone entity (**Syzygy Holdings B.V.** EU / **Syzygy Defense, Inc.** US).

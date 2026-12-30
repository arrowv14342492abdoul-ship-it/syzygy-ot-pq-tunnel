# Security Policy

## Supported Versions

`@syzygy-pqc/ot-pq-tunnel` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V.**

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.1.x` | Yes | Current production release (FIPS 203 `ML-KEM-1024` + FIPS 204 `ML-DSA-87` 2-peer wire handshake, separate directional `i2r`/`r2i` AEAD keys & nonces, RFC 6479 64-bit sliding anti-replay window, hard uint32 seqNo rekey cutoff, bounded LRU epoch-qualified XOR FEC, and post-AEAD authenticated `0-RTT` HKDF-SHA-512 key ratchet) |
| `< 1.1` | No | Upgrade immediately to `1.1.0` or later (fixes replay, bidirectional nonce reuse, and unauthenticated ratchet DoS) |

## Cryptographic & Supply-Chain Guarantees

1. **Minimal Dependency Footprint (`1` Audited Dependency)**: Runtime dependencies are strictly limited to `@noble/post-quantum` (`^0.8.0`, audited pure JS FIPS 203 / FIPS 204 primitives) and Node.js 22 built-in modules (`node:crypto`, `node:dgram`).
2. **CNSA 2.0 Category 5 Epoch Handshake**: Every session establishes ephemeral forward-secret shared secrets using **NIST FIPS 203 `ML-KEM-1024`** (`1,568 B` public key / `1,568 B` ciphertext / `32 B` shared secret) mutually authenticated with **NIST FIPS 204 `ML-DSA-87`** (`2,592 B` public key / `4,627 B` signature) bound to the full SHA-512 handshake transcript.
3. **Separate Directional Keys & RFC 6479 Anti-Replay**: `HKDF-SHA-512` derives separate `i2r` and `r2i` 32 B AEAD keys and 12 B nonce salts with a 1-byte direction discriminator in AAD and nonce derivation (zero Frame #1 bidirectional nonce reuse). `openFrame()` enforces a 64-bit RFC 6479 sliding anti-replay window committed strictly after AEAD authentication succeeds, and `sealFrame()` enforces a hard `uint32` cutoff (`0xfffffff0`).
4. **Authenticate-Before-FEC & Post-AEAD Authenticated Ratchet**: Every data/parity shard is independently AEAD-authenticated before entering bounded LRU (`maxGroups = 256`) epoch-qualified XOR recovery. Candidate next-epoch keys (`peekNextEpochKeys()`) verify incoming ratchet frames BEFORE committing or zeroizing live epoch keys (`Buffer.fill(0)`).
5. **MTU Fragmentation Immunity**: Both control-plane handshake chunks and steady-state data/parity frames strictly enforce `<= 1,280 B` UDP payloads and fail closed on oversize datagrams (`> 1,234 B`).

## Reporting a Vulnerability

If you discover a cryptographic flaw, nonce construction bug, FEC buffer parsing vulnerability, or signature verification bypass:

1. **Do NOT open a public GitHub issue** for unpatched security vulnerabilities.
2. Submit a private report via **GitHub Security Advisories** at:
   `https://github.com/arrowv14342492abdoul-ship-it/syzygy-ot-pq-tunnel/security/advisories/new`
3. Include:
   - Affected `@syzygy-pqc/ot-pq-tunnel` version and Node.js version
   - Minimal sanitized reproduction script or wire-frame hex capture (never include production private keys)
4. We aim to acknowledge reports within **48 hours** and release a verified patch with regression tests within **7 days** for critical findings.

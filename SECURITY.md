# Security Policy

## Supported Versions

`@syzygy-pqc/ot-pq-tunnel` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V.**

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.0.x` | Yes | Current production release (FIPS 203 `ML-KEM-1024` + FIPS 204 `ML-DSA-87` authenticated epoch handshake, `28 B` deterministic framing header, `AES-256-GCM` / `ChaCha20-Poly1305`, `<= 1,280 B` safe MTU, authenticated systematic XOR FEC, and `0-RTT` HKDF-SHA-512 forward-secret key ratchet) |
| `< 1.0` | No | Upgrade to `1.0.0` or later |

## Cryptographic & Supply-Chain Guarantees

1. **Minimal Dependency Footprint**: Runtime dependencies are strictly limited to `@noble/post-quantum` (`^0.8.0`, audited pure JS FIPS 203 / FIPS 204 primitives) and Node.js 22 built-in modules (`node:crypto`, `node:dgram`, `node:net`).
2. **CNSA 2.0 Category 5 Epoch Handshake**: Every session establishes ephemeral forward-secret shared secrets using **NIST FIPS 203 `ML-KEM-1024`** (`1,568 B` public key / `1,568 B` ciphertext / `32 B` shared secret) mutually authenticated with **NIST FIPS 204 `ML-DSA-87`** (`2,592 B` public key / `4,627 B` signature) bound to the full SHA-512 handshake transcript.
3. **Authenticate-Before-FEC Invariant**: Every steady-state data frame AND every systematic XOR FEC parity shard is independently authenticated via `AES-256-GCM` or `ChaCha20-Poly1305` with the `28 B` binary wire header bound as Associated Authenticated Data (AAD). Unauthenticated or tampered shards are rejected prior to XOR recovery, preventing parity-poisoning attacks.
4. **Deterministic Nonce Uniqueness & Forward-Secret Ratchet**: 96-bit AEAD nonces are deterministically constructed from the epoch `12 B` HKDF nonce salt XORed with `(domainTag, epoch, seqNo)`, eliminating CSPRNG stalls in real-time OT loops and guaranteeing zero nonce reuse. Advancing an epoch via `ratchetEpoch()` derives fresh `(aeadKey, nonceSalt, chainKey)` via `HKDF-SHA-512` and immediately zeroizes (`Buffer.fill(0)`) retired secret buffers in memory.
5. **MTU Fragmentation Immunity**: Both control-plane handshake chunks and steady-state data/parity frames strictly enforce `<= 1,280 B` UDP payloads, preventing IP fragmentation drops across IEC 61850 substations, 5G GTP-U backhauls, and DVB-S2X satellite gateways.

## Reporting a Vulnerability

If you discover a cryptographic flaw, nonce construction bug, FEC buffer parsing vulnerability, or signature verification bypass:

1. **Do NOT open a public GitHub issue** for unpatched security vulnerabilities.
2. Submit a private report via **GitHub Security Advisories** at:
   `https://github.com/arrowv14342492abdoul-ship-it/syzygy-ot-pq-tunnel/security/advisories/new`
3. Include:
   - Affected `@syzygy-pqc/ot-pq-tunnel` version and Node.js version
   - Minimal sanitized reproduction script or wire-frame hex capture (never include production private keys)
4. We aim to acknowledge reports within **48 hours** and release a verified patch with regression tests within **7 days** for critical findings.

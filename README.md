# `@syzygy-pqc/ot-pq-tunnel`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fot-pq-tunnel?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/ot-pq-tunnel)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=ot-pq-tunnel&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

**Apache-2.0 Deterministic Post-Quantum OT, 5G & SATCOM Framing Tunnel (`FIPS 203 ML-KEM-1024` + `FIPS 204 ML-DSA-87` + `28 B` Wire Header + `AES-256-GCM` / `ChaCha20-Poly1305` + Systematic XOR FEC + `0-RTT` Key Ratchet)**

Built by **Syzygy Holdings B.V.** (Standalone EU Entity · Netherlands) & **Syzygy Defense, Inc.** (Standalone US Entity).

---

## Why Raw Post-Quantum TLS Breaks OT, 5G Backhaul & SATCOM

Standard TLS 1.3 over TCP fails deterministic operational-technology and satellite links once CNSA 2.0 Post-Quantum key shares (`ML-KEM-1024`: `1,568 B`) and certificate chains (`ML-DSA-87`: `4,627 B` per signature, `~18 KB` chains) are enabled:

1. **TCP Head-of-Line (HoL) Retransmit Stalls**: A single dropped packet on a **600 ms GEO DVB-S2X** link or EMI-noisy **IEC 61850 substation** stalls the entire TCP stream for `600–1,800 ms` — violating `< 4 ms` GOOSE/SV trip budgets by orders of magnitude.
2. **IP Fragmentation on `1,280 B` MTU Links**: Raw PQC TLS handshakes exceed TCP IW10 (`14.6 KB`) and industrial/5G GTP-U/DVB-S2X `1,280 B` safe MTU envelopes, causing silent drops behind industrial firewalls and modem encapsulators.
3. **Handshake Rekey Interruptions**: Re-running a full multi-RTT TLS handshake on a GEO satellite link costs `1,200–2,400 ms` of dead air.

`@syzygy-pqc/ot-pq-tunnel` eliminates every one of these failure modes with a real, zero-speculation deterministic framing protocol:

- **Authenticated PQ Epoch Handshake**: Real **NIST FIPS 203 `ML-KEM-1024`** (`1,568 B` ciphertext, `32 B` shared secret) + **NIST FIPS 204 `ML-DSA-87`** (`4,627 B` mutual peer authentication) over MTU-safe `<= 1,280 B` control chunks, deriving `32 B` AEAD key + `12 B` deterministic nonce salt + `32 B` forward-secret chain key via **RFC 5869 `HKDF-SHA-512`**.
- **Deterministic `28 B` Binary Header + AEAD**: Compact `28 B` header (bound as AAD) + `AES-256-GCM` or `ChaCha20-Poly1305` ciphertext + `16 B` authentication tag = `44 B` total overhead, strictly clamped to `<= 1,280 B` MTU (`<= 1,236 B` payload).
- **Authenticated Systematic XOR FEC (`(k, 1)`)**: Emits one AEAD-encrypted XOR parity shard per `k` data frames. Any single lost packet per FEC block is reconstructed byte-for-byte with **0 RTT retransmission stall**; tampered parity shards are rejected by AEAD before reaching the XOR matrix.
- **Zero-RTT Forward-Secret Key Ratchet**: Advances epoch keys in-band via `HKDF-SHA-512` and zeroizes retired key buffers with zero handshake round-trips.

---

## Supported Link Profiles

| Profile ID | Target Domain | RTT | Jitter Budget | Safe MTU | Default Cipher | FEC `(k, r)` |
| :--- | :--- | :---: | :---: | :---: | :--- | :---: |
| `IEC_61850_62351_SUBSTATION` | HV Substation GOOSE / Sampled Values | `0.6 ms` | `< 4.0 ms` | `1,280 B` | `AES-256-GCM` | `(4, 1)` |
| `IEC_62443_SL4_SCADA` | Critical ICS / SCADA / DNP3-SAv6 | `8.0 ms` | `< 15.0 ms` | `1,280 B` | `AES-256-GCM` | `(4, 1)` |
| `GSMA_PQ03_5G_CORE` | 5G SA Core SBA & GTP-U N3/N9 | `4.0 ms` | `< 5.0 ms` | `1,280 B` | `ChaCha20-Poly1305` | `(5, 1)` |
| `DVB_S2X_GEO_600MS` | GEO Defense/Maritime SATCOM (`35,786 km`) | `600.0 ms` | `< 2.0 ms` framing | `1,280 B` | `ChaCha20-Poly1305` | `(3, 1)` |
| `DVB_S2X_LEO_40MS` | LEO Constellation / Optical ISL (`550 km`) | `40.0 ms` | `< 3.0 ms` framing | `1,280 B` | `ChaCha20-Poly1305` | `(4, 1)` |

---

## Quick Start

```bash
# Install
npm install @syzygy-pqc/ot-pq-tunnel

# Run complete cryptographic + FEC + live UDP loopback selftest
node bin/ot-pq-tunnel.mjs selftest

# Benchmark IEC 61850/62351 substation profile with 5% simulated wire loss
node bin/ot-pq-tunnel.mjs benchmark --profile=IEC_61850_62351_SUBSTATION --loss=5

# Benchmark DVB-S2X 600 ms GEO SATCOM profile with ChaCha20-Poly1305 and 8% loss
node bin/ot-pq-tunnel.mjs benchmark --profile=DVB_S2X_GEO_600MS --cipher=chacha20-poly1305 --loss=8

# Start a live local UDP PQ tunnel proxy
node bin/ot-pq-tunnel.mjs proxy --mode=demo --listen=127.0.0.1:47808 --profile=IEC_61850_62351_SUBSTATION

# Run unit & live loopback test suite
node --test test/otPqTunnel.test.mjs
```

### Docker

```bash
docker build -t syzygy/ot-pq-tunnel:1.0.0 .
docker run --rm syzygy/ot-pq-tunnel:1.0.0
docker run --rm syzygy/ot-pq-tunnel:1.0.0 benchmark --profile=DVB_S2X_GEO_600MS --loss=5
```

---

## Programmatic Usage (ESM)

```js
import {
  OT_SATCOM_PROFILES,
  generatePeerIdentity,
  performEpochHandshake,
  sealDataFrame,
  openFrame,
  buildFecParityPayload,
  recoverMissingDataShard,
  ratchetSessionEpoch,
  runLiveLoopbackTunnelBenchmark,
} from '@syzygy-pqc/ot-pq-tunnel';

const report = await runLiveLoopbackTunnelBenchmark({
  profileId: 'IEC_61850_62351_SUBSTATION',
  packetLossPct: 5,
  frameCount: 60,
});
console.log(report.jitter, report.fecRecovery);
```

---

## License

Apache License 2.0

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF / CycloneDX CBOM | **€0 Forever** | `yarn add @syzygy-pqc/ot-pq-tunnel` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €349/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=ot-pq-tunnel&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Enterprise Suite (`OT-SATCOM-PQ Gateway`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=ot-pq-tunnel&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/dual-pqc-sign`) | **Micro-metered** | [`dual-pqc-sign`](https://syzygy-pqc.eu/api/x402/invoke/dual-pqc-sign) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->

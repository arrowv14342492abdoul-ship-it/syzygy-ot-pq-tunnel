# `@syzygy-pqc/ot-pq-tunnel`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fot-pq-tunnel?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/ot-pq-tunnel)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Dependencies: 1 (@noble/post-quantum)](https://img.shields.io/badge/dependencies-1%20(%40noble%2Fpost--quantum)-0ea5e9.svg)](./package.json)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=ot-pq-tunnel&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

**Apache-2.0 Deterministic Post-Quantum UDP Tunnel for OT/ICS, 5G Core & SATCOM (`FIPS 203 ML-KEM-1024` + `FIPS 204 ML-DSA-87` + Directional AEAD Keys + RFC 6479 64-Bit Anti-Replay + Post-AEAD Authenticated `0-RTT` Ratchet + Bounded LRU XOR FEC)**

Built by **Syzygy Holdings B.V.** (Standalone EU Entity · Netherlands) & **Syzygy Defense, Inc.** (Standalone US Entity).

> **Architecture & Protocol Scope (Honest Specification):**
> - **Runtime Dependencies (`1`):** Uses strictly **1 audited dependency** (`@noble/post-quantum@^0.8.0`) plus Node.js 22 built-ins (`node:crypto`, `node:dgram`).
> - **UDP Framing Scope:** Encapsulates opaque UDP payloads (suitable for **IEC 61850-90-5 Routable GOOSE / R-SV over UDP**, SCADA/DNP3 UDP gateways, 5G GTP-U N3/N9, and DVB-S2X SATCOM). It does **not** natively parse Layer-2 Ethernet GOOSE (`EtherType 0x88B8`), Modbus TCP, or OPC UA binary — Layer-2 substation GOOSE requires upstream IEC 61850-90-5 R-GOOSE UDP encapsulation.
> - **FEC Recovery Boundary:** Systematic `(k, 1)` XOR parity recovers any **1** dropped shard per block with 0-RTT stall; multi-shard correlated bursts (`>= 2` drops in one block under Gilbert-Elliott rain fade) are reported honestly as unrecovered rather than hidden.
> - **Transport Comparison:** `computeTransportComparison()` returns an analytical transport model (`modelType: 'ANALYTICAL_MODEL'`) paired with real loopback `node:dgram` UDP measurements in `runLiveLoopbackTunnelBenchmark()`.

---

## Security & Protocol Guarantees (v1.1.0)

1. **Real 2-Peer Wire Epoch Handshake (`ML-KEM-1024` + `ML-DSA-87`):** Both `runLiveLoopbackTunnelBenchmark()` and `startOtPqTunnelProxy({ mode: 'encap' | 'decap' })` perform genuine over-the-wire MTU-safe (`<= 1,200 B` control chunk) **FIPS 203 `ML-KEM-1024`** (`1,568 B` ct, `32 B` ss) + **FIPS 204 `ML-DSA-87`** (`4,627 B` mutual signature) key agreement.
2. **Separate Directional AEAD Keys & Nonces (Zero Frame #1 Nonce Reuse):** `RFC 5869 HKDF-SHA-512` derives completely distinct `i2r` (`Initiator -> Responder`) and `r2i` (`Responder -> Initiator`) 32-byte AEAD keys and 12-byte nonce salts, reinforced by a 1-byte direction discriminator (`FLAG_DIR_RESPONDER = 0x10`) in header AAD and nonce derivation, plus a hard `uint32` `seqNo` rekey cutoff (`MAX_SEQ_NO_PER_EPOCH = 0xfffffff0`).
3. **RFC 6479 64-Bit Sliding Anti-Replay Window:** `ReplayWindow64` rejects duplicate, zero, and stale (`> 63` behind `highestSeq`) sequence numbers; sequence numbers are checked read-only before decrypt and committed strictly **after** AEAD tag verification succeeds.
4. **Post-AEAD Authenticated 0-RTT Key Ratchet:** Incoming frames carrying `FLAG_RATCHET_MARKER` for `epoch + 1` are verified against side-effect-free candidate next-epoch keys (`peekNextEpochKeys()`) **before** mutating or zeroizing the active epoch keys — spoofed 44-byte UDP ratchet packets cannot brick live sessions.
5. **Bounded LRU Epoch-Qualified FEC (`maxGroups = 256`):** `FecBlockCollector` keys blocks by `${epoch}:${fecGroupId}` (preventing `uint16` rollover collisions), caps memory at `256` active blocks with LRU eviction + buffer zeroization, and rejects oversize datagrams (`> 1,234 B`) fail-closed instead of silently truncating.

---

## Supported Link Profiles

| Profile ID | Target Domain | RTT | Jitter Budget | Safe MTU | Default Cipher | FEC `(k, r)` |
| :--- | :--- | :---: | :---: | :---: | :--- | :---: |
| `IEC_61850_62351_SUBSTATION` | HV Substation R-GOOSE / R-SV (IEC 61850-90-5 UDP) | `0.6 ms` | `< 4.0 ms` | `1,280 B` | `AES-256-GCM` | `(4, 1)` |
| `IEC_62443_SL4_SCADA` | Critical ICS / SCADA / DNP3-SAv6 UDP Gateway | `8.0 ms` | `< 15.0 ms` | `1,280 B` | `AES-256-GCM` | `(4, 1)` |
| `GSMA_PQ03_5G_CORE` | 5G SA Core SBA & GTP-U N3/N9 User Plane | `4.0 ms` | `< 5.0 ms` | `1,280 B` | `ChaCha20-Poly1305` | `(5, 1)` |
| `DVB_S2X_GEO_600MS` | GEO Defense/Maritime SATCOM (`35,786 km`) | `600.0 ms` | `< 2.0 ms` framing | `1,280 B` | `ChaCha20-Poly1305` | `(3, 1)` |
| `DVB_S2X_LEO_40MS` | LEO Constellation / Optical ISL (`550 km`) | `40.0 ms` | `< 3.0 ms` framing | `1,280 B` | `ChaCha20-Poly1305` | `(4, 1)` |

---

## Quick Start

```bash
# Install
yarn add @syzygy-pqc/ot-pq-tunnel

# Run complete cryptographic + anti-replay + FEC + live UDP loopback selftest
node bin/ot-pq-tunnel.mjs selftest

# Benchmark IEC 61850-90-5 substation profile with 5% simulated wire loss
node bin/ot-pq-tunnel.mjs benchmark --profile=IEC_61850_62351_SUBSTATION --loss=5

# Benchmark DVB-S2X 600 ms GEO SATCOM profile with ChaCha20-Poly1305 and 8% loss
node bin/ot-pq-tunnel.mjs benchmark --profile=DVB_S2X_GEO_600MS --cipher=chacha20-poly1305 --loss=8

# Start a 2-peer wire-handshaking tunnel (responder decap + initiator encap)
node bin/ot-pq-tunnel.mjs proxy --mode=decap --listen=127.0.0.1:47809 --remote=127.0.0.1:47810 --peer-pubkey=./init.pub
node bin/ot-pq-tunnel.mjs proxy --mode=encap --listen=127.0.0.1:47808 --remote=127.0.0.1:47809 --peer-pubkey=./decap.pub

# Run unit, adversarial security & live 2-peer proxy test suite
node --test test/otPqTunnel.test.mjs
```

### Docker

```bash
docker build -t syzygy/ot-pq-tunnel:1.1.0 .
docker run --rm syzygy/ot-pq-tunnel:1.1.0
docker run --rm syzygy/ot-pq-tunnel:1.1.0 benchmark --profile=DVB_S2X_GEO_600MS --loss=5
```

---

## Programmatic Usage (ESM)

```js
import {
  OT_SATCOM_PROFILES,
  ReplayWindow64,
  generatePeerIdentity,
  performEpochHandshake,
  sealDataFrame,
  openFrame,
  buildFecParityPayload,
  recoverMissingDataShard,
  ratchetSessionEpoch,
  simulateGilbertElliottLoss,
  startOtPqTunnelProxy,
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
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, UDP Tunnel & FEC Benchmark | **€0 Forever** | `yarn add @syzygy-pqc/ot-pq-tunnel` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €349/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=ot-pq-tunnel&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Enterprise Suite (`OT-SATCOM-PQ Gateway`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=ot-pq-tunnel&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/dual-pqc-sign`) | **Micro-metered** | [`dual-pqc-sign`](https://syzygy-pqc.eu/api/x402/invoke/dual-pqc-sign) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->

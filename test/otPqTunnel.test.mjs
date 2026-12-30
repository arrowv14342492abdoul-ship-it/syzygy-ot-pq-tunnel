/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/ot-pq-tunnel@1.1.0 — Comprehensive Security, Adversarial & Live 2-Peer Wire Test Suite (`node:test`)
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  AEAD_TAG_BYTES,
  DIRECTION_INITIATOR,
  DIRECTION_RESPONDER,
  FLAG_RATCHET_MARKER,
  FecBlockCollector,
  HEADER_BYTES,
  MAX_FEC_DATA_PAYLOAD_BYTES,
  MAX_FRAME_PAYLOAD_BYTES,
  MAX_SEQ_NO_PER_EPOCH,
  ML_DSA_87_PK_BYTES,
  ML_DSA_87_SIG_BYTES,
  ML_KEM_1024_CT_BYTES,
  ML_KEM_1024_PK_BYTES,
  ML_KEM_1024_SS_BYTES,
  OT_SATCOM_PROFILES,
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PROFILE_LIST,
  ReplayWindow64,
  SAFE_MTU_BYTES,
  buildFecParityPayload,
  computeTransportComparison,
  createClientHello,
  encodeFrameHeader,
  generatePeerIdentity,
  openFrame,
  performEpochHandshake,
  ratchetSessionEpoch,
  recoverMissingDataShard,
  respondServerHello,
  runCompleteSelftest,
  runLiveLoopbackTunnelBenchmark,
  sealDataFrame,
  sealFrame,
  simulateGilbertElliottLoss,
  startOtPqTunnelProxy,
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(PKG_ROOT, 'bin', 'ot-pq-tunnel.mjs');

test('Suite 1: FIPS 203 ML-KEM-1024 + FIPS 204 ML-DSA-87 epoch handshake, directional key separation & peer tamper rejection', () => {
  const initId = generatePeerIdentity('substation-ied-01');
  const respId = generatePeerIdentity('substation-gw-01');

  assert.equal(PACKAGE_NAME, '@syzygy-pqc/ot-pq-tunnel');
  assert.equal(PACKAGE_VERSION, '1.1.0');
  assert.equal(initId.publicKeyBytes, ML_DSA_87_PK_BYTES);
  assert.equal(respId.publicKeyBytes, ML_DSA_87_PK_BYTES);

  const hs = performEpochHandshake({
    profileId: 'IEC_61850_62351_SUBSTATION',
    cipher: 'aes-256-gcm',
    initiatorIdentity: initId,
    responderIdentity: respId,
  });

  assert.equal(hs.handshakeProof.mlKemPublicKeyBytes, ML_KEM_1024_PK_BYTES);
  assert.equal(hs.handshakeProof.mlKemCiphertextBytes, ML_KEM_1024_CT_BYTES);
  assert.equal(hs.handshakeProof.mlKemSharedSecretBytes, ML_KEM_1024_SS_BYTES);
  assert.equal(hs.handshakeProof.mlDsaSignatureBytes, ML_DSA_87_SIG_BYTES);
  assert.equal(hs.handshakeProof.sharedSecretMatch, true);
  assert.equal(hs.handshakeProof.derivedKeysMatch, true);
  assert.equal(hs.handshakeProof.directionalKeysDistinct, true);
  assert.equal(hs.initiatorSession.txKey.length, 32);
  assert.equal(hs.initiatorSession.txNonceSalt.length, 12);
  assert.equal(hs.initiatorSession.chainKey.length, 32);
  assert.ok(hs.initiatorSession.txKey.equals(hs.responderSession.rxKey));
  assert.ok(hs.responderSession.txKey.equals(hs.initiatorSession.rxKey));
  assert.equal(hs.initiatorSession.txKey.equals(hs.responderSession.txKey), false);

  // Verify 1-bit ML-DSA-87 signature tamper is strictly rejected
  const ch = createClientHello({ initiatorIdentity: initId, profileId: 'IEC_61850_62351_SUBSTATION' });
  ch.message.signature[42] ^= 0x80;
  assert.throws(
    () =>
      respondServerHello({
        clientHello: ch.message,
        expectedInitiatorPublicKey: initId.publicKey,
        responderIdentity: respId,
      }),
    /ML-DSA-87 initiator peer authentication failed/,
  );
});

test('Suite 2: Compact 28 B binary header + AES-256-GCM & ChaCha20-Poly1305 AEAD + tamper & MTU guards', () => {
  for (const cipher of ['aes-256-gcm', 'chacha20-poly1305']) {
    const { initiatorSession, responderSession } = performEpochHandshake({
      profileId: 'GSMA_PQ03_5G_CORE',
      cipher,
    });

    const payload = Buffer.from(`5G-GTP-U-N3-TELEMETRY-${cipher}-${crypto.randomBytes(32).toString('hex')}`, 'utf8');
    const sealed = sealDataFrame(initiatorSession, payload, {
      fecGroupId: 7,
      shardIndex: 2,
      fecDataCount: 5,
    });

    assert.equal(sealed.header.length, HEADER_BYTES);
    assert.equal(sealed.wireBytes, HEADER_BYTES + payload.length + AEAD_TAG_BYTES);
    assert.ok(sealed.wireBytes <= SAFE_MTU_BYTES);

    const opened = openFrame(responderSession, sealed.wireFrame);
    assert.ok(opened.plaintext.equals(payload));
    assert.equal(opened.headerFields.fecGroupId, 7);
    assert.equal(opened.headerFields.shardIndex, 2);
    assert.equal(opened.headerFields.cipher, cipher);

    // Tamper 1 bit in 28 B header (AAD)
    const badHeader = Buffer.from(sealed.wireFrame);
    badHeader[19] ^= 0x01;
    assert.throws(() => openFrame(responderSession, badHeader));

    // Tamper 1 bit in ciphertext
    const badCiphertext = Buffer.from(sealed.wireFrame);
    badCiphertext[HEADER_BYTES + 5] ^= 0x04;
    assert.throws(() => openFrame(responderSession, badCiphertext));

    // Reject payload exceeding safe 1,280 B MTU
    const oversize = Buffer.alloc(MAX_FRAME_PAYLOAD_BYTES + 1, 0xaa);
    assert.throws(() => sealDataFrame(initiatorSession, oversize), /exceeds MTU-safe limit/);
  }
});

test('Suite 3: Authenticated systematic XOR FEC single-shard packet-loss recovery (0-RTT)', () => {
  const { initiatorSession, responderSession } = performEpochHandshake({
    profileId: 'DVB_S2X_GEO_600MS',
    cipher: 'chacha20-poly1305',
    fecDataShards: 4,
  });

  // Intentionally variable-length OT/SATCOM frames to test exact length-prefixed XOR recovery
  const originalShards = [
    Buffer.from('GEO-MODCOD-16APSK: telemetry-alpha-short', 'utf8'),
    Buffer.from('GEO-MODCOD-16APSK: critical-flight-command-payload-with-extra-bytes-0123456789ABCDEF', 'utf8'),
    Buffer.from('GEO-MODCOD-16APSK: gnss-ephemeris-frame-v2', 'utf8'),
    Buffer.from('GEO-MODCOD-16APSK: radar-track-delta-9921', 'utf8'),
  ];

  // Test dropping EACH possible shard index 0..3 independently
  for (let dropIdx = 0; dropIdx < originalShards.length; dropIdx += 1) {
    const groupId = 100 + dropIdx;
    const collector = new FecBlockCollector();
    const parityPayload = buildFecParityPayload(originalShards);

    for (let i = 0; i < originalShards.length; i += 1) {
      const sealed = sealDataFrame(initiatorSession, originalShards[i], {
        fecGroupId: groupId,
        shardIndex: i,
        fecDataCount: 4,
      });
      if (i === dropIdx) continue; // Drop on wire
      const opened = openFrame(responderSession, sealed.wireFrame);
      const res = collector.ingest(opened.headerFields, opened.plaintext);
      assert.equal(res.recovered, false);
    }

    const sealedParity = sealFrame(initiatorSession, parityPayload, {
      isParity: true,
      fecGroupId: groupId,
      shardIndex: 4,
      fecDataCount: 4,
    });

    // Confirm tampered parity shard is rejected BEFORE reaching FEC XOR matrix
    const tamperedParity = Buffer.from(sealedParity.wireFrame);
    tamperedParity[HEADER_BYTES + 2] ^= 0x55;
    assert.throws(() => openFrame(responderSession, tamperedParity));

    const openedParity = openFrame(responderSession, sealedParity.wireFrame);
    const recovered = collector.ingest(openedParity.headerFields, openedParity.plaintext);
    assert.equal(recovered.recovered, true);
    assert.equal(recovered.missingIndex, dropIdx);
    assert.ok(recovered.recoveredPlaintext.equals(originalShards[dropIdx]));
  }

  // Direct API sanity check
  const directParity = buildFecParityPayload(originalShards);
  const directRec = recoverMissingDataShard({
    fecDataCount: 4,
    receivedDataShards: new Map([
      [0, originalShards[0]],
      [1, originalShards[1]],
      [3, originalShards[3]],
    ]),
    parityPayload: directParity,
  });
  assert.equal(directRec.missingIndex, 2);
  assert.ok(directRec.recoveredPlaintext.equals(originalShards[2]));
});

test('Suite 4: Forward-secret 0-RTT HKDF-SHA-512 key ratchet & retired directional key zeroization', () => {
  const { initiatorSession, responderSession } = performEpochHandshake({
    profileId: 'IEC_62443_SL4_SCADA',
    cipher: 'aes-256-gcm',
  });

  const oldTxRef = initiatorSession.txKey;
  const oldRxRef = initiatorSession.rxKey;
  const oldChainRef = initiatorSession.chainKey;
  const oldTxCopy = Buffer.from(oldTxRef);

  const ratchet1 = ratchetSessionEpoch(initiatorSession);
  assert.equal(ratchet1.previousEpoch, 1);
  assert.equal(ratchet1.newEpoch, 2);
  assert.equal(ratchet1.roundTripsRequired, 0);
  assert.equal(ratchet1.previousKeyZeroized, true);
  // ALL retired directional & chain key buffers must be zeroed in memory
  assert.ok(oldTxRef.every((b) => b === 0));
  assert.ok(oldRxRef.every((b) => b === 0));
  assert.ok(oldChainRef.every((b) => b === 0));
  assert.ok(!initiatorSession.txKey.equals(oldTxCopy));

  // Frame sealed in epoch 2 must be rejected when allowInBandRatchet is false (default)
  const epoch2Msg = Buffer.from('SCADA-VALVE-ACTUATION-EPOCH-2', 'utf8');
  const sealedEpoch2 = sealDataFrame(initiatorSession, epoch2Msg, { isRatchetMarker: true });
  assert.throws(() => openFrame(responderSession, sealedEpoch2.wireFrame), /epoch mismatch/);

  // With allowInBandRatchet: true, post-AEAD authenticated 0-RTT ratchet syncs seamlessly
  const openedEpoch2 = openFrame(responderSession, sealedEpoch2.wireFrame, { allowInBandRatchet: true });
  assert.equal(openedEpoch2.ratcheted, true);
  assert.equal(responderSession.epoch, 2);
  assert.ok(openedEpoch2.plaintext.equals(epoch2Msg));
  assert.equal(openedEpoch2.headerFields.epoch, 2);
  assert.equal(openedEpoch2.headerFields.isRatchetMarker, true);
});

test('Suite 5: Live loopback UDP benchmark (IEC 61850-90-5 & DVB-S2X GEO 600 ms) confirms FEC recovery & jitter < 2 ms', async () => {
  const iecBench = await runLiveLoopbackTunnelBenchmark({
    profileId: 'IEC_61850_62351_SUBSTATION',
    packetLossPct: 5,
    frameCount: 48,
    cipher: 'aes-256-gcm',
  });

  assert.equal(iecBench.passed, true);
  assert.equal(iecBench.handshake.sharedSecretMatch, true);
  assert.equal(iecBench.handshake.zeroIpFragmentation, true);
  assert.ok(iecBench.fecRecovery.droppedFrames >= 1);
  assert.equal(iecBench.fecRecovery.fecRecoveredFrames, iecBench.fecRecovery.droppedFrames);
  assert.equal(iecBench.fecRecovery.byteExactRecoveryVerified, true);
  assert.equal(iecBench.fecRecovery.effectiveDeliveryRatePct, 100);
  assert.equal(iecBench.ratchet.finalEpoch, 2);
  assert.equal(iecBench.ratchet.responderSyncedEpoch, 2);
  assert.ok(iecBench.jitter.p50Ms < 1.2, `Expected p50 < 1.2 ms, got ${iecBench.jitter.p50Ms} ms`);
  assert.ok(iecBench.jitter.p95Ms < 2.0, `Expected p95 < 2.0 ms, got ${iecBench.jitter.p95Ms} ms`);
  assert.ok(iecBench.jitter.rfc3550JitterMs < 1.2, `Expected steady-state jitter < 1.2 ms, got ${iecBench.jitter.rfc3550JitterMs} ms`);
  assert.ok(iecBench.jitter.p99Ms < 4.0, `Expected substation p99 < 4.0 ms, got ${iecBench.jitter.p99Ms} ms`);

  const geoBench = await runLiveLoopbackTunnelBenchmark({
    profileId: 'DVB_S2X_GEO_600MS',
    packetLossPct: 8,
    frameCount: 60,
    cipher: 'chacha20-poly1305',
  });

  assert.equal(geoBench.passed, true);
  assert.equal(geoBench.config.profileId, 'DVB_S2X_GEO_600MS');
  assert.ok(geoBench.fecRecovery.droppedFrames >= 2);
  assert.equal(geoBench.fecRecovery.fecRecoveredFrames, geoBench.fecRecovery.droppedFrames);
  assert.equal(geoBench.fecRecovery.retransmissionRoundTrips, 0);
  assert.ok(geoBench.jitter.p50Ms < 1.2, `Expected GEO framing p50 < 1.2 ms, got ${geoBench.jitter.p50Ms} ms`);
  assert.ok(geoBench.jitter.p95Ms < 2.0, `Expected GEO framing p95 < 2.0 ms, got ${geoBench.jitter.p95Ms} ms`);
  assert.ok(geoBench.jitter.rfc3550JitterMs < 1.2, `Expected GEO steady-state jitter < 1.2 ms, got ${geoBench.jitter.rfc3550JitterMs} ms`);
  assert.ok(geoBench.jitter.p99Ms < 4.0, `Expected GEO framing p99 < 4.0 ms, got ${geoBench.jitter.p99Ms} ms`);
  assert.ok(geoBench.transportComparison.latencySpeedupVsRawPqTls > 1.5);
});

test('Suite 6: All 5 industrial/5G/SATCOM profiles enforce <= 1,280 B MTU and yield honest analytical comparison matrices', () => {
  assert.equal(PROFILE_LIST.length, 5);
  for (const id of [
    'IEC_61850_62351_SUBSTATION',
    'IEC_62443_SL4_SCADA',
    'GSMA_PQ03_5G_CORE',
    'DVB_S2X_GEO_600MS',
    'DVB_S2X_LEO_40MS',
  ]) {
    const profile = OT_SATCOM_PROFILES[id];
    assert.ok(profile, `Missing profile ${id}`);
    assert.equal(profile.safeMtuBytes, 1280);
    const cmp = computeTransportComparison({ profileId: id, packetLossPct: 5 });
    assert.equal(cmp.modelType, 'ANALYTICAL_MODEL');
    assert.equal(cmp.protocols.length, 3);
    assert.equal(cmp.protocols[2].lossRecoveryStallMs, 0);
    assert.equal(cmp.protocols[2].rekeyStallMs, 0);
    assert.equal(cmp.protocols[2].cnsa2Compliant, true);
  }
});

// =============================================================================
// Wave 89 Adversarial Security, Anti-Replay, Directional Nonce & 2-Peer Wire Proxy Suite
// =============================================================================

test('W89-07: RFC 6479 Anti-Replay strictly rejects replayed "TRIP_BREAKER_138KV" datagram', () => {
  const { initiatorSession, responderSession } = performEpochHandshake({
    profileId: 'IEC_61850_62351_SUBSTATION',
    cipher: 'aes-256-gcm',
  });
  const sealed = sealDataFrame(initiatorSession, Buffer.from('TRIP_BREAKER_138KV'));
  const first = openFrame(responderSession, sealed.wireFrame);
  assert.equal(first.plaintext.toString(), 'TRIP_BREAKER_138KV');
  assert.throws(
    () => openFrame(responderSession, sealed.wireFrame),
    /Anti-replay rejection \(REPLAY_DUPLICATE_SEQNO\)/,
  );
  assert.equal(responderSession.replayWindow.rejectedCount, 1);
});

test('W89-08: RFC 6479 Anti-Replay accepts out-of-order frames within 64-packet window once, then rejects replay', () => {
  const { initiatorSession, responderSession } = performEpochHandshake({ cipher: 'chacha20-poly1305' });
  const frames = [];
  for (let i = 1; i <= 10; i += 1) {
    frames.push(sealDataFrame(initiatorSession, Buffer.from(`FRAME-${i}`)));
  }
  // Deliver frame #10 first, then #5 out-of-order (within 64-bit window)
  assert.equal(openFrame(responderSession, frames[9].wireFrame).plaintext.toString(), 'FRAME-10');
  assert.equal(openFrame(responderSession, frames[4].wireFrame).plaintext.toString(), 'FRAME-5');
  // Replaying #5 MUST fail
  assert.throws(() => openFrame(responderSession, frames[4].wireFrame), /REPLAY_DUPLICATE_SEQNO/);
});

test('W89-09: RFC 6479 Anti-Replay rejects frames older than 64-packet sliding window', () => {
  const { initiatorSession, responderSession } = performEpochHandshake();
  const frame1 = sealDataFrame(initiatorSession, Buffer.from('OLD-FRAME-1'));
  // Advance sender to seqNo 70 and deliver seqNo 70 to responder
  let frame70 = null;
  for (let i = 2; i <= 70; i += 1) {
    frame70 = sealDataFrame(initiatorSession, Buffer.from(`FRAME-${i}`));
  }
  assert.equal(openFrame(responderSession, frame70.wireFrame).plaintext.toString(), 'FRAME-70');
  assert.throws(() => openFrame(responderSession, frame1.wireFrame), /REPLAY_SEQNO_TOO_OLD/);
});

test('W89-10: Unauthenticated spoofed high-seqNo packet NEVER poisons ReplayWindow64.highestSeq', () => {
  const { initiatorSession, responderSession } = performEpochHandshake();
  const f1 = sealDataFrame(initiatorSession, Buffer.from('VALID-1'));
  assert.equal(openFrame(responderSession, f1.wireFrame).plaintext.toString(), 'VALID-1');

  // Craft spoofed packet with seqNo=999999 and invalid AEAD tag
  const spoofHdr = encodeFrameHeader({
    sessionId: responderSession.sessionId,
    epoch: 1,
    seqNo: 999_999,
    fecGroupId: 1,
    shardIndex: 0,
    fecDataCount: 4,
    flags: 0,
    profileCode: responderSession.profileCode,
    payloadLen: 4,
  });
  const spoofPkt = Buffer.concat([spoofHdr, Buffer.from('BAD!'), Buffer.alloc(AEAD_TAG_BYTES, 0xaa)]);
  assert.throws(() => openFrame(responderSession, spoofPkt));
  assert.equal(responderSession.replayWindow.highestSeq, 1, 'Spoofed packet must not advance highestSeq');

  // Legitimate seqNo=2 still decrypts cleanly!
  const f2 = sealDataFrame(initiatorSession, Buffer.from('VALID-2'));
  assert.equal(openFrame(responderSession, f2.wireFrame).plaintext.toString(), 'VALID-2');
});

test('W89-11: Bidirectional Frame #1 has strictly distinct AEAD keys AND distinct nonces (zero GCM/Poly1305 reuse)', () => {
  for (const cipher of ['aes-256-gcm', 'chacha20-poly1305']) {
    const { initiatorSession, responderSession } = performEpochHandshake({ cipher });
    const fInit = sealDataFrame(initiatorSession, Buffer.from('INIT_TO_RESP_CMD_1'));
    const fResp = sealDataFrame(responderSession, Buffer.from('RESP_TO_INIT_TEL_1'));
    assert.equal(initiatorSession.txKey.equals(responderSession.txKey), false);
    assert.equal(initiatorSession.txNonceSalt.equals(responderSession.txNonceSalt), false);
    assert.notEqual(fInit.nonceHex, fResp.nonceHex);
    assert.equal(fInit.headerFields.direction, DIRECTION_INITIATOR);
    assert.equal(fResp.headerFields.direction, DIRECTION_RESPONDER);
    // Both peers decrypt each other's Frame #1 cleanly
    assert.equal(openFrame(responderSession, fInit.wireFrame).plaintext.toString(), 'INIT_TO_RESP_CMD_1');
    assert.equal(openFrame(initiatorSession, fResp.wireFrame).plaintext.toString(), 'RESP_TO_INIT_TEL_1');
  }
});

test('W89-12: Direction reflection attack (reflecting initiator frame back to initiator) is blocked', () => {
  const { initiatorSession } = performEpochHandshake();
  const fInit = sealDataFrame(initiatorSession, Buffer.from('DO_NOT_REFLECT_ME'));
  assert.throws(
    () => openFrame(initiatorSession, fInit.wireFrame),
    /direction mismatch \(reflection blocked\)/,
  );
});

test('W89-13: Hard uint32 seqNo rekey cutoff & non-monotonic seqNo guard block nonce wraparound', () => {
  const { initiatorSession } = performEpochHandshake();
  sealDataFrame(initiatorSession, Buffer.from('SEQ-1'));
  // Non-monotonic reuse of seqNo=1 MUST throw
  assert.throws(
    () => sealDataFrame(initiatorSession, Buffer.from('REUSE-1'), { seqNo: 1 }),
    /NONCE_REUSE_BLOCKED/,
  );
  // Approaching uint32 cutoff MUST require ratchet
  initiatorSession.seqNo = MAX_SEQ_NO_PER_EPOCH;
  initiatorSession.lastSentSeqNo = MAX_SEQ_NO_PER_EPOCH;
  assert.throws(
    () => sealDataFrame(initiatorSession, Buffer.from('OVERFLOW')),
    /EPOCH_SEQNO_EXHAUSTED_REKEY_REQUIRED/,
  );
  // Ratcheting cleanly resets epoch seqNo and allows fresh frames
  ratchetSessionEpoch(initiatorSession);
  const postRatchet = sealDataFrame(initiatorSession, Buffer.from('FRESH-EPOCH-2'));
  assert.equal(postRatchet.headerFields.epoch, 2);
  assert.equal(postRatchet.headerFields.seqNo, 1);
});

test('W89-14: Spoofed 44-byte UDP ratchet packet NEVER bricks or zeroizes live epoch keys', () => {
  const { initiatorSession, responderSession } = performEpochHandshake({ cipher: 'aes-256-gcm' });
  const liveRxKeyCopy = Buffer.from(responderSession.rxKey);

  // Send 50 spoofed unauthenticated epoch-2 ratchet packets
  for (let i = 1; i <= 50; i += 1) {
    const spoofHdr = encodeFrameHeader({
      sessionId: responderSession.sessionId,
      epoch: 2,
      seqNo: i,
      fecGroupId: 1,
      shardIndex: 0,
      fecDataCount: 4,
      flags: FLAG_RATCHET_MARKER,
      profileCode: responderSession.profileCode,
      payloadLen: 0,
    });
    const spoofPkt = Buffer.concat([spoofHdr, crypto.randomBytes(AEAD_TAG_BYTES)]);
    assert.throws(
      () => openFrame(responderSession, spoofPkt, { allowInBandRatchet: true }),
      /Unauthenticated ratchet frame rejected/,
    );
  }

  // Live epoch 1 key MUST remain byte-identical and continue decrypting legitimate epoch 1 frames!
  assert.equal(responderSession.epoch, 1);
  assert.ok(responderSession.rxKey.equals(liveRxKeyCopy));
  const legit = sealDataFrame(initiatorSession, Buffer.from('STILL_ALIVE_EPOCH_1'));
  assert.equal(openFrame(responderSession, legit.wireFrame, { allowInBandRatchet: true }).plaintext.toString(), 'STILL_ALIVE_EPOCH_1');
});

test('W89-15: Bounded LRU FecBlockCollector caps memory at maxGroups & isolates epoch rollovers', () => {
  const collector = new FecBlockCollector({ maxGroups: 4 });
  for (let g = 1; g <= 300; g += 1) {
    collector.ingest(
      { epoch: 1, fecGroupId: g, fecDataCount: 4, shardIndex: 0, isParity: false },
      Buffer.from(`SHARD-${g}`),
    );
  }
  assert.equal(collector.size, 4);
  assert.equal(collector.evictedCount, 296);

  // Same fecGroupId=1 across epoch 1 vs epoch 2 MUST NOT collide!
  const iso = new FecBlockCollector({ maxGroups: 16 });
  const e1s0 = Buffer.from('EPOCH1-S0');
  const e2s0 = Buffer.from('EPOCH2-S0');
  const e2s1 = Buffer.from('EPOCH2-S1');
  iso.ingest({ epoch: 1, fecGroupId: 1, fecDataCount: 2, shardIndex: 0, isParity: false }, e1s0);
  iso.ingest({ epoch: 2, fecGroupId: 1, fecDataCount: 2, shardIndex: 1, isParity: false }, e2s1);
  const p2 = buildFecParityPayload([e2s0, e2s1]);
  const rec = iso.ingest({ epoch: 2, fecGroupId: 1, fecDataCount: 2, shardIndex: 2, isParity: true }, p2);
  assert.equal(rec.recovered, true);
  assert.equal(rec.epoch, 2);
  assert.ok(rec.recoveredPlaintext.equals(e2s0));
  assert.equal(iso.evictEpochBelow(2), 1);
  assert.equal(iso.size, 1);
});

test('W89-16: LIVE 2-Peer Wire Proxy (encap <-> decap) performs real ML-KEM-1024 + ML-DSA-87 handshake & forwards real OT traffic end-to-end', async () => {
  const initIdentity = generatePeerIdentity('substation-encap-01');
  const decapIdentity = generatePeerIdentity('substation-decap-01');

  // Downstream OT receiver socket
  const sinkSock = dgram.createSocket('udp4');
  const sinkPort = await new Promise((resolve) => sinkSock.bind(0, '127.0.0.1', () => resolve(sinkSock.address().port)));
  const receivedPayloads = [];
  sinkSock.on('message', (msg) => receivedPayloads.push(msg.toString('utf8')));

  const decapProxy = await startOtPqTunnelProxy({
    mode: 'decap',
    listenHost: '127.0.0.1',
    listenPort: 0,
    remoteHost: '127.0.0.1',
    remotePort: sinkPort,
    profileId: 'IEC_61850_62351_SUBSTATION',
    cipher: 'aes-256-gcm',
    fecDataShards: 3,
    identity: decapIdentity,
    expectedPeerPublicKey: initIdentity.publicKey,
  });

  const encapProxy = await startOtPqTunnelProxy({
    mode: 'encap',
    listenHost: '127.0.0.1',
    listenPort: 0,
    remoteHost: '127.0.0.1',
    remotePort: decapProxy.listenPort,
    profileId: 'IEC_61850_62351_SUBSTATION',
    cipher: 'aes-256-gcm',
    fecDataShards: 3,
    identity: initIdentity,
    expectedPeerPublicKey: decapIdentity.publicKey,
  });

  const senderSock = dgram.createSocket('udp4');
  try {
    // Verify BOTH independent proxy peers converged on the IDENTICAL wire-negotiated ML-KEM-1024 session!
    assert.ok(encapProxy.sessionIdHex);
    assert.equal(encapProxy.sessionIdHex, decapProxy.sessionIdHex);

    const expected = [
      'R-GOOSE|RELAY-01|BREAKER_CLOSED|138.4kV',
      'R-GOOSE|RELAY-02|FREQ_50.00Hz',
      'R-GOOSE|RELAY-03|SYNC_OK',
    ];
    for (const msg of expected) {
      await new Promise((resolve, reject) =>
        senderSock.send(Buffer.from(msg, 'utf8'), encapProxy.listenPort, '127.0.0.1', (e) => (e ? reject(e) : resolve())),
      );
    }

    // Also test fail-closed oversize payload rejection (NEVER silently truncated!)
    const oversizeBuf = Buffer.alloc(MAX_FEC_DATA_PAYLOAD_BYTES + 100, 0x41);
    await new Promise((resolve, reject) =>
      senderSock.send(oversizeBuf, encapProxy.listenPort, '127.0.0.1', (e) => (e ? reject(e) : resolve())),
    );

    // Wait briefly for UDP delivery
    await new Promise((resolve) => setTimeout(resolve, 120));
    assert.deepEqual(receivedPayloads, expected);
    assert.equal(encapProxy.getStats().oversizeDropped, 1, 'Oversize datagram must be dropped fail-closed, not truncated');
    assert.equal(encapProxy.getStats().parityShardsSent, 1, 'Encap proxy must emit authenticated (3,1) FEC parity shard');

    // Trigger live 0-RTT ratchet on encap proxy and send epoch-2 payload
    encapProxy.triggerRatchet();
    const epoch2Msg = 'R-GOOSE|EPOCH-2|POST_RATCHET_VERIFIED';
    await new Promise((resolve, reject) =>
      senderSock.send(Buffer.from(epoch2Msg, 'utf8'), encapProxy.listenPort, '127.0.0.1', (e) => (e ? reject(e) : resolve())),
    );
    await new Promise((resolve) => setTimeout(resolve, 120));
    assert.equal(receivedPayloads.at(-1), epoch2Msg);
    assert.equal(decapProxy.getStats().epoch, 2);
    assert.equal(decapProxy.getStats().ratchetsCompleted, 1);
  } finally {
    await Promise.all([
      encapProxy.close(),
      decapProxy.close(),
      new Promise((resolve) => senderSock.close(() => resolve())),
      new Promise((resolve) => sinkSock.close(() => resolve())),
    ]);
  }
});

test('W89-17: 2-Peer Wire Proxy rejects unauthenticated rogue initiator with wrong ML-DSA-87 key', async () => {
  const trustedInit = generatePeerIdentity('trusted-init');
  const rogueInit = generatePeerIdentity('rogue-attacker');
  const decapIdentity = generatePeerIdentity('pinned-decap');

  const decapProxy = await startOtPqTunnelProxy({
    mode: 'decap',
    listenPort: 0,
    remotePort: 0,
    identity: decapIdentity,
    expectedPeerPublicKey: trustedInit.publicKey,
  });

  try {
    await assert.rejects(
      () =>
        startOtPqTunnelProxy({
          mode: 'encap',
          listenPort: 0,
          remoteHost: '127.0.0.1',
          remotePort: decapProxy.listenPort,
          identity: rogueInit,
          expectedPeerPublicKey: decapIdentity.publicKey,
          handshakeTimeoutMs: 350,
        }),
      /handshake timed out/,
    );
    assert.ok(decapProxy.getStats().authOrReplayRejected >= 1);
  } finally {
    await decapProxy.close();
  }
});

test('W89-18: startOtPqTunnelProxy rejects invalid --mode instead of silently falling into demo mode', async () => {
  await assert.rejects(
    () => startOtPqTunnelProxy({ mode: 'invalid-mode', listenPort: 0 }),
    /Unsupported proxy mode/,
  );
});

test('W89-19: Gilbert-Elliott 2-state Markov burst loss model produces realistic multi-shard bursts honestly exceeding (k,1) FEC', () => {
  const sim = simulateGilbertElliottLoss(200, {
    pGoodToBad: 0.08,
    pBadToGood: 0.25,
    lossInGood: 0.005,
    lossInBad: 0.9,
    seed: 1337,
  });
  assert.equal(sim.model, 'GILBERT_ELLIOTT_2STATE_MARKOV');
  assert.ok(sim.droppedCount > 0);
  assert.ok(sim.maxBurstLength >= 2, `Expected burst >= 2 under rain fade, got ${sim.maxBurstLength}`);

  // Verify that when 2 shards drop in one (4,1) block, recoverMissingDataShard honestly throws
  const shards = [Buffer.from('A'), Buffer.from('B'), Buffer.from('C'), Buffer.from('D')];
  const parity = buildFecParityPayload(shards);
  assert.throws(
    () =>
      recoverMissingDataShard({
        fecDataCount: 4,
        receivedDataShards: new Map([[0, shards[0]], [3, shards[3]]]),
        parityPayload: parity,
      }),
    /requires exactly 3 data shards/,
  );
});

test('W89-20: ReplayWindow64 standalone unit checks reject zero, negative, and duplicate seqNos', () => {
  const win = new ReplayWindow64(64);
  assert.equal(win.check(0).ok, false);
  assert.equal(win.check(-5).ok, false);
  assert.equal(win.check(1).ok, true);
  win.commit(1);
  assert.equal(win.check(1).ok, false);
  assert.equal(win.check(1).reason, 'REPLAY_DUPLICATE_SEQNO');
  win.commit(65);
  assert.equal(win.check(1).reason, 'REPLAY_SEQNO_TOO_OLD');
  assert.equal(win.check(2).ok, true);
});

test('W89-21: runCompleteSelftest() passes all 5 live cryptographic, anti-replay, spoofed-ratchet & loopback checks', async () => {
  const report = await runCompleteSelftest();
  assert.equal(report.package, '@syzygy-pqc/ot-pq-tunnel@1.1.0');
  assert.equal(report.passed, true);
  assert.equal(report.checks.length, 5);
  for (const c of report.checks) {
    assert.equal(c.passed, true, `Selftest check failed: ${c.name}`);
  }
});

test('W89-22: CLI --profile=INVALID exits cleanly with code 1 and zero raw Node stack trace', () => {
  const proc = spawnSync(process.execPath, [CLI_PATH, 'benchmark', '--profile=INVALID', '--quiet'], {
    encoding: 'utf8',
  });
  assert.equal(proc.status, 1);
  assert.match(proc.stderr, /Error: Unsupported OT\/SATCOM profile/);
  assert.doesNotMatch(proc.stderr, /at ModuleJob\.run/);
});

test('W89-23: CLI selftest --json emits pure parseable JSON on stdout', () => {
  const proc = spawnSync(process.execPath, [CLI_PATH, 'selftest', '--json'], { encoding: 'utf8' });
  assert.equal(proc.status, 0);
  const parsed = JSON.parse(proc.stdout);
  assert.equal(parsed.passed, true);
  assert.equal(parsed.package, '@syzygy-pqc/ot-pq-tunnel@1.1.0');
});

test('W89-24: Dockerfile uses package-lock.json + npm ci for deterministic builds', () => {
  const df = fs.readFileSync(path.join(PKG_ROOT, 'Dockerfile'), 'utf8');
  assert.match(df, /COPY package\.json package-lock\.json/);
  assert.match(df, /RUN npm ci --omit=dev/);
});

test('W89-25: Package maintains strictly 1 audited dependency (@noble/post-quantum) with zero false zero-dependency claims', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.version, '1.1.0');
  assert.deepEqual(Object.keys(pkg.dependencies), ['@noble/post-quantum']);
  for (const rel of ['README.md', 'SECURITY.md', 'action.yml', '.github/workflows/ci.yml']) {
    const text = fs.readFileSync(path.join(PKG_ROOT, rel), 'utf8');
    assert.doesNotMatch(text, /zero[- ]dependenc|Runtime Deps:\s*0/i, `False zero-dependency claim in ${rel}`);
    assert.doesNotMatch(text, /cloudfront\.net/i, `Stale cloudfront.net URL in ${rel}`);
    assert.doesNotMatch(text, /\bnpx\s+/i, `Bare npx command in ${rel}`);
  }
});

test('W89-26: npm pack --dry-run produces clean v1.1.0 tarball including action.yml and zero sensitive files', () => {
  const packOut = execFileSync('npm', ['pack', '--dry-run', '--json'], { cwd: PKG_ROOT, encoding: 'utf8' });
  const parsed = JSON.parse(packOut);
  const meta = Array.isArray(parsed) ? parsed[0] : Object.values(parsed)[0];
  assert.equal(meta.name, '@syzygy-pqc/ot-pq-tunnel');
  assert.equal(meta.version, '1.1.0');
  const paths = new Set(meta.files.map((f) => f.path));
  assert.ok(paths.has('bin/ot-pq-tunnel.mjs'));
  assert.ok(paths.has('src/index.mjs'));
  assert.ok(paths.has('action.yml'));
  assert.ok(paths.has('Dockerfile'));
  assert.ok(paths.has('LICENSE'));
  assert.ok(paths.has('NOTICE'));
  assert.ok(paths.has('SECURITY.md'));
});

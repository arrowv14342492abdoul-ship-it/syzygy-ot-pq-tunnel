/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/ot-pq-tunnel@1.0.0 — Node.js Test Suite (`node:test`)
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  AEAD_TAG_BYTES,
  FecBlockCollector,
  HEADER_BYTES,
  MAX_FRAME_PAYLOAD_BYTES,
  ML_DSA_87_PK_BYTES,
  ML_DSA_87_SIG_BYTES,
  ML_KEM_1024_CT_BYTES,
  ML_KEM_1024_PK_BYTES,
  ML_KEM_1024_SS_BYTES,
  OT_SATCOM_PROFILES,
  PROFILE_LIST,
  SAFE_MTU_BYTES,
  buildFecParityPayload,
  computeTransportComparison,
  createClientHello,
  generatePeerIdentity,
  openFrame,
  performEpochHandshake,
  ratchetSessionEpoch,
  recoverMissingDataShard,
  respondServerHello,
  runLiveLoopbackTunnelBenchmark,
  sealDataFrame,
  sealFrame,
} from '../src/index.mjs';

test('Suite 1: FIPS 203 ML-KEM-1024 + FIPS 204 ML-DSA-87 epoch handshake & peer tamper rejection', () => {
  const initId = generatePeerIdentity('substation-ied-01');
  const respId = generatePeerIdentity('substation-gw-01');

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
  assert.equal(hs.initiatorSession.aeadKey.length, 32);
  assert.equal(hs.initiatorSession.nonceSalt.length, 12);
  assert.equal(hs.initiatorSession.chainKey.length, 32);
  assert.ok(hs.initiatorSession.aeadKey.equals(hs.responderSession.aeadKey));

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

test('Suite 4: Forward-secret 0-RTT HKDF-SHA-512 key ratchet & retired key zeroization', () => {
  const { initiatorSession, responderSession } = performEpochHandshake({
    profileId: 'IEC_62443_SL4_SCADA',
    cipher: 'aes-256-gcm',
  });

  const oldAeadRef = initiatorSession.aeadKey;
  const oldChainRef = initiatorSession.chainKey;
  const oldAeadCopy = Buffer.from(oldAeadRef);

  const ratchet1 = ratchetSessionEpoch(initiatorSession);
  assert.equal(ratchet1.previousEpoch, 1);
  assert.equal(ratchet1.newEpoch, 2);
  assert.equal(ratchet1.roundTripsRequired, 0);
  assert.equal(ratchet1.previousKeyZeroized, true);
  // Retired buffers must be zeroed in memory
  assert.ok(oldAeadRef.every((b) => b === 0));
  assert.ok(oldChainRef.every((b) => b === 0));
  assert.ok(!initiatorSession.aeadKey.equals(oldAeadCopy));

  // Frame sealed in epoch 2 must be rejected by responder still in epoch 1
  const epoch2Msg = Buffer.from('SCADA-VALVE-ACTUATION-EPOCH-2', 'utf8');
  const sealedEpoch2 = sealDataFrame(initiatorSession, epoch2Msg, { isRatchetMarker: true });
  assert.throws(() => openFrame(responderSession, sealedEpoch2.wireFrame), /epoch mismatch/);

  // Once responder ratchets in-band (0-RTT), decryption succeeds cleanly
  const respRatchet = ratchetSessionEpoch(responderSession);
  assert.equal(respRatchet.newEpoch, 2);
  const openedEpoch2 = openFrame(responderSession, sealedEpoch2.wireFrame);
  assert.ok(openedEpoch2.plaintext.equals(epoch2Msg));
  assert.equal(openedEpoch2.headerFields.epoch, 2);
  assert.equal(openedEpoch2.headerFields.isRatchetMarker, true);
});

test('Suite 5: Live loopback UDP benchmark (IEC 61850 Substation & DVB-S2X GEO 600 ms) confirms FEC recovery & jitter < 2 ms', async () => {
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

test('Suite 6: All 5 industrial/5G/SATCOM profiles enforce <= 1,280 B MTU and yield valid comparison matrices', () => {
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
    assert.equal(cmp.protocols.length, 3);
    assert.equal(cmp.protocols[2].lossRecoveryStallMs, 0);
    assert.equal(cmp.protocols[2].rekeyStallMs, 0);
    assert.equal(cmp.protocols[2].cnsa2Compliant, true);
  }
});

#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({ pkgSlug: 'ot-pq-tunnel', starterSkuId: 'syz-pqc-radar-mtc-starter-mo', cliffSlug: 'cnsa2-cra-nis2-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/ot-pq-tunnel CLI
 * Commands:
 *   ot-pq-tunnel selftest [--json]
 *   ot-pq-tunnel benchmark --profile=IEC_61850_62351_SUBSTATION [--loss=5] [--cipher=aes-256-gcm|chacha20-poly1305] [--frames=48] [--json]
 *   ot-pq-tunnel proxy [--mode=demo|encap|decap] [--listen=127.0.0.1:47808] [--remote=127.0.0.1:47809] [--profile=IEC_61850_62351_SUBSTATION] [--cipher=aes-256-gcm]
 *   ot-pq-tunnel profiles [--json]
 */

import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PROFILE_LIST,
  runCompleteSelftest,
  runLiveLoopbackTunnelBenchmark,
  startOtPqTunnelProxy,
} from '../src/index.mjs';

function parseFlags(argv) {
  const flags = {};
  for (const arg of argv) {
    if (!arg.startsWith('--')) continue;
    const eqIdx = arg.indexOf('=');
    if (eqIdx > 2) {
      flags[arg.slice(2, eqIdx)] = arg.slice(eqIdx + 1);
    } else {
      flags[arg.slice(2)] = true;
    }
  }
  return flags;
}

function parseHostPort(spec, fallbackHost, fallbackPort) {
  if (typeof spec !== 'string' || !spec.includes(':')) {
    return { host: fallbackHost, port: fallbackPort };
  }
  const idx = spec.lastIndexOf(':');
  const host = spec.slice(0, idx) || fallbackHost;
  const port = Number(spec.slice(idx + 1));
  return { host, port: Number.isFinite(port) && port >= 0 ? port : fallbackPort };
}

function printUsage() {
  console.log(`${PACKAGE_NAME} v${PACKAGE_VERSION} — Deterministic Post-Quantum OT/5G/SATCOM Tunnel CLI`);
  console.log('');
  console.log('Usage:');
  console.log('  ot-pq-tunnel selftest [--json]');
  console.log(
    '  ot-pq-tunnel benchmark --profile=IEC_61850_62351_SUBSTATION [--loss=5] [--cipher=aes-256-gcm|chacha20-poly1305] [--frames=48] [--json]',
  );
  console.log(
    '  ot-pq-tunnel proxy [--mode=demo|encap|decap] [--listen=127.0.0.1:47808] [--remote=127.0.0.1:47809] [--profile=IEC_61850_62351_SUBSTATION]',
  );
  console.log('  ot-pq-tunnel profiles [--json]');
  console.log('');
  console.log('Profiles:');
  for (const p of PROFILE_LIST) {
    console.log(`  - ${p.id} (RTT=${p.baseRttMs}ms, budget=${p.maxLatencyBudgetMs}ms, MTU=${p.safeMtuBytes}B, FEC=(${p.defaultFecDataShards},1))`);
  }
}

const args = process.argv.slice(2);
const cmd = args[0] || '--help';
const flags = parseFlags(args.slice(1));

if (cmd === '-v' || cmd === '--version') {
  console.log(PACKAGE_VERSION);
  process.exit(0);
}

if (cmd === '-h' || cmd === '--help') {
  printUsage();
  process.exit(0);
}

if (cmd === 'profiles') {
  if (flags.json) {
    console.log(JSON.stringify({ package: `${PACKAGE_NAME}@${PACKAGE_VERSION}`, profiles: PROFILE_LIST }, null, 2));
  } else {
    printUsage();
  }
  process.exit(0);
}

if (cmd === 'selftest') {
  const report = await runCompleteSelftest();
  if (flags.json) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.passed ? 0 : 1);
  }

  console.log(`=== ${PACKAGE_NAME} v${PACKAGE_VERSION} Live Cryptographic & UDP Loopback Selftest ===`);
  for (const c of report.checks) {
    console.log(`  [${c.passed ? 'PASS' : 'FAIL'}] ${c.name} — ${c.detail}`);
  }
  console.log(
    `\n[${report.passed ? 'PASS' : 'FAIL'}] ${PACKAGE_NAME} v${PACKAGE_VERSION} selftest ${report.passed ? 'PASSED' : 'FAILED'}!`,
  );
  process.exit(report.passed ? 0 : 1);
}

if (cmd === 'benchmark') {
  const profileId = typeof flags.profile === 'string' ? flags.profile : 'IEC_61850_62351_SUBSTATION';
  const loss = flags.loss !== undefined ? Number(flags.loss) : undefined;
  const frames = flags.frames !== undefined ? Number(flags.frames) : 60;
  const payload = flags.payload !== undefined ? Number(flags.payload) : undefined;
  const fecK = flags['fec-k'] !== undefined ? Number(flags['fec-k']) : undefined;
  const cipher = typeof flags.cipher === 'string' ? flags.cipher : undefined;

  const result = await runLiveLoopbackTunnelBenchmark({
    profileId,
    packetLossPct: Number.isFinite(loss) ? loss : undefined,
    frameCount: Number.isFinite(frames) ? frames : 60,
    payloadBytes: Number.isFinite(payload) ? payload : undefined,
    fecDataShards: Number.isFinite(fecK) ? fecK : undefined,
    cipher,
    triggerRatchet: flags['no-ratchet'] ? false : true,
  });

  if (flags.json) {
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.passed ? 0 : 1);
  }

  console.log(`=== ${PACKAGE_NAME} v${PACKAGE_VERSION} Live UDP Loopback Benchmark ===`);
  console.log(`  Profile:     ${result.config.profileId} (${result.config.profileName})`);
  console.log(`  Cipher/MTU:  ${result.config.cipher} · Max Wire=${result.mtuTelemetry.maxWireFrameBytes} B <= ${result.mtuTelemetry.safeMtuBytes} B MTU`);
  console.log(
    `  Handshake:   ML-KEM-1024 (${result.handshake.mlKemCiphertextBytes} B ct) + ML-DSA-87 (${result.handshake.mlDsaSignatureBytes} B sig) in ${result.handshake.liveUdpHandshakeMs} ms (${result.handshake.controlChunksTransmitted} MTU-safe chunks)`,
  );
  console.log(
    `  Jitter:      p50=${result.jitter.p50Ms} ms · p95=${result.jitter.p95Ms} ms · p99=${result.jitter.p99Ms} ms · RFC3550=${result.jitter.rfc3550JitterMs} ms`,
  );
  console.log(
    `  FEC (${result.config.fecDataShards},1):   dropped=${result.fecRecovery.droppedFrames} · recovered=${result.fecRecovery.fecRecoveredFrames} · delivery=${result.fecRecovery.effectiveDeliveryRatePct}% (0-RTT retransmit stalls)`,
  );
  console.log(
    `  Ratchet:     epoch 1 -> ${result.ratchet.finalEpoch} (responder synced=${result.ratchet.responderSyncedEpoch}, old key zeroized=${result.ratchet.previousKeyZeroized})`,
  );
  console.log(
    `\n[${result.passed ? 'PASS' : 'FAIL'}] Benchmark ${result.benchmarkId} ${result.passed ? 'PASSED' : 'FAILED'}`,
  );
  process.exit(result.passed ? 0 : 1);
}

if (cmd === 'proxy') {
  const mode = typeof flags.mode === 'string' ? flags.mode : 'demo';
  const listen = parseHostPort(flags.listen, '127.0.0.1', 47808);
  const remote = parseHostPort(flags.remote, '127.0.0.1', 47809);
  const profileId = typeof flags.profile === 'string' ? flags.profile : 'IEC_61850_62351_SUBSTATION';
  const cipher = typeof flags.cipher === 'string' ? flags.cipher : undefined;

  const proxy = await startOtPqTunnelProxy({
    mode,
    listenHost: listen.host,
    listenPort: listen.port,
    remoteHost: remote.host,
    remotePort: remote.port,
    profileId,
    cipher,
  });

  console.log(
    `[${PACKAGE_NAME}] Proxy active (mode=${proxy.mode}, profile=${proxy.profileId}, cipher=${proxy.cipher}) listening on udp://${proxy.listenEndpoint} -> udp://${proxy.remoteEndpoint} (session=${proxy.sessionIdHex})`,
  );

  const shutdown = async () => {
    const stats = proxy.getStats();
    console.log(`\n[${PACKAGE_NAME}] Shutting down proxy (forwarded=${stats.framesForwarded}, epoch=${stats.epoch})`);
    await proxy.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
} else {
  console.error(`Unknown command: ${cmd}`);
  printUsage();
  process.exit(1);
}

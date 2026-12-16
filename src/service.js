'use strict';
// Wires Ledger + FileStore + AnomalyDetector + HTTP server, with fail-closed startup.
const { Ledger, assertEntryLimits } = require('./ledger');
const { FileStore } = require('./store');
const { AnomalyDetector, AnomalyLog } = require('./anomaly');
const { createServer, sealAndPersist } = require('./server');
const { entryHash } = require('./crypto');

function fail(code, message, errors) {
  const e = new Error(message);
  e.code = code;
  if (errors) e.errors = errors;
  return e;
}

/**
 * openService({ dataDir, config }) -> { ledger, store, detector, anomalyLog, server, recovery, seal(), close() }
 * Throws (and releases the lock) if the stored chain is corrupt, tampered with, or contradicts config.pinnedCheckpoint.
 * The returned server is NOT listening.
 */
function openService({ dataDir, config = {} } = {}) {
  const cfg = config || {};
  if (cfg.requireAllowlist === true && !(Array.isArray(cfg.allowedActors) && cfg.allowedActors.length > 0)) {
    throw fail('ALLOWLIST_REQUIRED', 'refusing to start: requireAllowlist is set but allowedActors is empty');
  }
  const log = typeof cfg.log === 'function' ? cfg.log : (...a) => console.warn(...a); // eslint-disable-line no-console
  const baseClock = typeof cfg.clock === 'function' ? cfg.clock : Date.now;
  let replayTs = null; // while replaying the WAL, entries are judged against their own ts (the skew window has passed)
  const clock = () => (replayTs === null ? baseClock() : replayTs);
  const ledgerOpts = { clock };
  if (cfg.skewMs !== undefined) ledgerOpts.skewMs = cfg.skewMs;

  const store = new FileStore(dataDir);
  store.open();
  let timers = [];
  let server = null;
  try {
    const blocks = store.loadBlocks();

    if (cfg.pinnedCheckpoint) {
      const r = Ledger.verifyAgainstCheckpoint(blocks, cfg.pinnedCheckpoint);
      if (!r.valid) throw fail('CHECKPOINT_FAILED', `refusing to start: pinned checkpoint check failed: ${r.errors[0].code}: ${r.errors[0].message}`, r.errors);
    }

    let ledger;
    if (blocks.length === 0) {
      ledger = new Ledger(ledgerOpts); // creates genesis
      store.appendBlock(ledger.blocks[0]);
    } else {
      try {
        ledger = new Ledger({ ...ledgerOpts, blocks });
      } catch (e) {
        throw fail('CHAIN_INVALID', `refusing to start: stored chain failed validation: ${e.message}`, e.errors);
      }
    }

    // Replay the write-ahead log. Nothing is applied without validation; nothing refused is dropped silently.
    const recovery = { replayed: 0, alreadySealed: 0, quarantined: [], truncatedTail: false, anomalyStateReset: false };
    const pending = store.loadPending();
    recovery.truncatedTail = pending.truncatedTail;
    if (pending.truncatedTail) log('clearstamp: pending.wal ended in a truncated line (crash during append); the partial entry was dropped');
    const sealed = new Map();
    for (const b of ledger.blocks) for (const en of b.entries) sealed.set(en.id, entryHash(en));
    let dropped = false;
    for (const en of pending.entries) {
      let reason = null;
      try {
        assertEntryLimits(en); // FIRST: nothing below may hash, recurse into or re-serialise an entry that violates the limits
        if (sealed.has(en.id) && sealed.get(en.id) === entryHash(en)) {
          // crash between writing the block and rewriting the WAL: already committed, not an error
          recovery.alreadySealed++;
          dropped = true;
          continue;
        }
        const t = Date.parse(en.ts);
        replayTs = Number.isNaN(t) ? null : t;
        ledger.append(en);
        recovery.replayed++;
      } catch (e) {
        reason = e && e.code ? `${e.code}: ${e.message}` : String(e && e.message);
      } finally {
        replayTs = null;
      }
      if (reason !== null) {
        store.quarantine(en, reason);
        const shownId = typeof en.id === 'string' ? en.id.slice(0, 128) : null;
        recovery.quarantined.push({ id: shownId, reason });
        dropped = true;
        log(`clearstamp: quarantined pending entry ${shownId}: ${reason} (see pending.rejected)`);
      }
    }
    if (dropped) store.rewritePending(ledger.pending.map((e) => structuredClone(e)));

    const detector = new AnomalyDetector(cfg.anomaly);
    try {
      const snap = store.loadAnomalyState();
      if (snap) detector.restore(snap);
    } catch (e) {
      recovery.anomalyStateReset = true;
      log(`clearstamp: anomaly.json unusable (${e.message}); starting the detector fresh`);
      detector.restore({ v: 1, actors: [] });
    }
    const anomalyLog = new AnomalyLog(cfg.anomalyLogSize);

    server = createServer({ ledger, store, detector, anomalyLog, config: cfg });

    const saveDetector = () => {
      try { store.saveAnomalyState(detector.snapshot()); } catch (e) { log(`clearstamp: could not save anomaly state: ${e.message}`); }
    };
    const every = (ms, fn) => { const t = setInterval(fn, ms); t.unref(); timers.push(t); };
    if (cfg.autoSealMs > 0) {
      every(cfg.autoSealMs, () => {
        try { sealAndPersist(ledger, store); } catch (e) { log(`clearstamp: auto-seal failed: ${e.message}`); }
      });
    }
    every(cfg.anomalySaveMs > 0 ? cfg.anomalySaveMs : 30000, saveDetector);

    let closed = null;
    const close = () => {
      if (closed) return closed;
      timers.forEach(clearInterval);
      timers = [];
      closed = new Promise((resolve) => {
        const finish = () => { saveDetector(); store.close(); resolve(); };
        if (server.listening) { server.close(finish); server.closeAllConnections(); } else finish();
      });
      return closed;
    };

    return { ledger, store, detector, anomalyLog, server, recovery, seal: (now) => sealAndPersist(ledger, store, now), close };
  } catch (e) {
    timers.forEach(clearInterval);
    store.close();
    throw e;
  }
}

module.exports = { openService };

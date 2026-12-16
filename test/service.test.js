'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { openService } = require('../src/service');
const { Ledger } = require('../src/ledger');
const { assertEntryLimits } = require('../src/limits');
const { generateKeyPair, signEntry } = require('../src/crypto');

const TOKEN = 'test-admin-token-0123456789';
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'clearstamp-svc-'));
const rm = (d) => fs.rmSync(d, { recursive: true, force: true });
const kp = generateKeyPair();
let n = 0;
const mk = (svc, ts = Date.now(), over = {}) => signEntry({ id: `s-${++n}-${Date.now()}`, ledger: svc.ledger.id, actor: kp.publicKey, ts: new Date(ts).toISOString(), type: 'event', payload: { enc: false, data: { n: 1 } }, ...over }, kp.privateKey);
const open = (dir, config = {}) => openService({ dataDir: dir, config: { adminToken: TOKEN, log: () => {}, ...config } });

async function withDir(fn) {
  const dir = tmp();
  try { await fn(dir); } finally { rm(dir); }
}

test('fresh dir: genesis created and persisted; reopen keeps same head', () => withDir(async (dir) => {
  const a = open(dir);
  const head = a.ledger.head.hash;
  assert.strictEqual(a.ledger.blocks.length, 1);
  await a.close();
  const b = open(dir);
  assert.strictEqual(b.ledger.head.hash, head);
  await b.close();
}));

test('restart: sealed chain and pending entries recovered', () => withDir(async (dir) => {
  const a = open(dir);
  const e1 = mk(a); a.ledger.append(e1); a.store.appendPending(e1);
  a.seal();
  const e2 = mk(a); a.ledger.append(e2); a.store.appendPending(e2);
  const head = a.ledger.head.hash;
  await a.close();
  const b = open(dir);
  assert.strictEqual(b.ledger.head.hash, head);
  assert.strictEqual(b.ledger.blocks.length, 2);
  assert.deepStrictEqual(b.ledger.pending.map((e) => e.id), [e2.id]);
  assert.strictEqual(b.recovery.replayed, 1);
  assert.ok(b.ledger.proof(e1.id));
  await b.close();
}));

test('pending entries older than the skew window still replay after downtime', () => withDir(async (dir) => {
  const t = Date.now();
  const a = open(dir, { clock: () => t });
  const e = mk(a, t); a.ledger.append(e); a.store.appendPending(e);
  await a.close();
  const b = open(dir, { clock: () => t + 3600e3 }); // an hour later
  assert.deepStrictEqual(b.ledger.pending.map((x) => x.id), [e.id]);
  assert.strictEqual(b.recovery.quarantined.length, 0);
  await b.close();
}));

test('tampered blocks.jsonl: service refuses to start and releases the lock', () => withDir(async (dir) => {
  const a = open(dir);
  const e = mk(a); a.ledger.append(e); a.store.appendPending(e); a.seal();
  await a.close();
  const f = path.join(dir, 'blocks.jsonl');
  const text = fs.readFileSync(f, 'utf8');
  assert.ok(text.includes('"n":1'));
  fs.writeFileSync(f, text.replace('"n":1', '"n":2')); // one byte
  assert.throws(() => open(dir), (err) => err.code === 'CHAIN_INVALID' && Array.isArray(err.errors) && err.errors.length > 0);
  assert.ok(!fs.existsSync(path.join(dir, 'lock')));
}));

test('truncated blocks.jsonl last line: refuses to start', () => withDir(async (dir) => {
  const a = open(dir);
  const e = mk(a); a.ledger.append(e); a.store.appendPending(e); a.seal();
  await a.close();
  const f = path.join(dir, 'blocks.jsonl');
  const text = fs.readFileSync(f, 'utf8');
  fs.writeFileSync(f, text.slice(0, -30));
  assert.throws(() => open(dir), /blocks\.jsonl line 2/);
}));

test('pinned checkpoint: truncation and rewrite refused, intact chain accepted', () => withDir(async (dir) => {
  const a = open(dir);
  for (let i = 0; i < 2; i++) { const e = mk(a); a.ledger.append(e); a.store.appendPending(e); a.seal(); }
  const cp = a.ledger.checkpoint();
  await a.close();
  const ok = open(dir, { pinnedCheckpoint: cp });
  await ok.close();
  const f = path.join(dir, 'blocks.jsonl');
  const lines = fs.readFileSync(f, 'utf8').split('\n');
  fs.writeFileSync(f, lines.slice(0, 2).join('\n') + '\n'); // drop the last block, chain stays internally valid
  const noPin = open(dir); await noPin.close(); // unpinned: truncation is undetectable by design
  assert.throws(() => open(dir, { pinnedCheckpoint: cp }), (e) => e.code === 'CHECKPOINT_FAILED' && e.errors[0].code === 'CHECKPOINT_TRUNCATED');
  assert.throws(() => open(dir, { pinnedCheckpoint: { ...cp, index: 1, hash: 'f'.repeat(64) } }), (e) => e.errors[0].code === 'CHECKPOINT_MISMATCH');
}));

test('pinned checkpoint on an empty data dir is refused', () => withDir(async (dir) => {
  assert.throws(() => open(dir, { pinnedCheckpoint: { index: 0, hash: '0'.repeat(64) } }), (e) => e.code === 'CHECKPOINT_FAILED');
}));

test('pending replay: forged, duplicate and malformed entries are quarantined, valid kept', () => withDir(async (dir) => {
  const a = open(dir);
  const good = mk(a);
  a.ledger.append(good); a.store.appendPending(good);
  await a.close();
  const forged = { ...mk(a), payload: { enc: false, data: { n: 999 } } }; // signature no longer matches
  const wal = path.join(dir, 'pending.wal');
  fs.appendFileSync(wal, JSON.stringify(forged) + '\n' + JSON.stringify(good) + '\n' + '{"foo":1}\n');
  const logs = [];
  const b = open(dir, { log: (m) => logs.push(m) });
  assert.deepStrictEqual(b.ledger.pending.map((e) => e.id), [good.id]);
  assert.strictEqual(b.recovery.quarantined.length, 3);
  assert.ok(logs.length >= 3);
  const rejected = fs.readFileSync(path.join(dir, 'pending.rejected'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.strictEqual(rejected.length, 3);
  assert.ok(rejected.some((r) => /duplicate/.test(r.reason)));
  assert.ok(rejected.some((r) => /signature/.test(r.reason)));
  assert.strictEqual(fs.readFileSync(wal, 'utf8').trim().split('\n').length, 1); // WAL cleaned of rejects
  await b.close();
}));

test('crash between block write and WAL rewrite: entries recognised as already sealed', () => withDir(async (dir) => {
  const a = open(dir);
  const e = mk(a); a.ledger.append(e); a.store.appendPending(e);
  const block = a.ledger.seal();
  a.store.appendBlock(block); // crash here: WAL never rewritten
  await a.close();
  const b = open(dir);
  assert.strictEqual(b.ledger.pending.length, 0);
  assert.strictEqual(b.recovery.alreadySealed, 1);
  assert.strictEqual(b.recovery.quarantined.length, 0);
  assert.ok(b.ledger.proof(e.id));
  await b.close();
}));

test('truncated WAL tail is reported and dropped; service starts', () => withDir(async (dir) => {
  const a = open(dir);
  const e = mk(a); a.ledger.append(e); a.store.appendPending(e);
  await a.close();
  fs.appendFileSync(path.join(dir, 'pending.wal'), '{"id":"x","ac');
  const b = open(dir);
  assert.strictEqual(b.recovery.truncatedTail, true);
  assert.strictEqual(b.ledger.pending.length, 1);
  await b.close();
}));

test('corrupt anomaly.json: warning, fresh detector, service starts', () => withDir(async (dir) => {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'anomaly.json'), '{{{');
  const logs = [];
  const a = open(dir, { log: (m) => logs.push(m) });
  assert.strictEqual(a.recovery.anomalyStateReset, true);
  assert.ok(logs.some((m) => /anomaly/.test(m)));
  assert.strictEqual(a.detector.size, 0);
  await a.close();
}));

test('detector snapshot persisted on close and restored', () => withDir(async (dir) => {
  const a = open(dir);
  a.detector.observe(mk(a));
  await a.close();
  const b = open(dir);
  assert.strictEqual(b.detector.size, 1);
  await b.close();
}));

test('second service on the same dir is refused while the first is open', () => withDir(async (dir) => {
  const a = open(dir);
  assert.throws(() => open(dir), (e) => e.code === 'STORE_LOCKED');
  await a.close();
  await open(dir).close();
}));

test('autoSealMs seals on a timer and close() stops it', () => withDir(async (dir) => {
  const a = open(dir, { autoSealMs: 20 });
  const e = mk(a); a.ledger.append(e); a.store.appendPending(e);
  await new Promise((r) => setTimeout(r, 120));
  assert.strictEqual(a.ledger.pending.length, 0);
  assert.strictEqual(a.ledger.blocks.length, 2);
  await a.close();
  const b = open(dir);
  assert.strictEqual(b.ledger.blocks.length, 2);
  assert.strictEqual(b.ledger.pending.length, 0);
  assert.ok(Ledger.validate(b.ledger.blocks).valid);
  await b.close();
}));

test('missing adminToken is refused and the lock is released', () => withDir(async (dir) => {
  assert.throws(() => openService({ dataDir: dir, config: { adminToken: 'short' } }), /adminToken/);
  await open(dir).close();
}));

// ---------------------------------------------------------------------------------------------------------------------
// F2: a deeply nested entry in the WAL must not wedge sealing or startup
const deepEntry = (a, depth) => {
  let v = 1;
  for (let i = 0; i < depth; i++) v = { a: v };
  return { id: `deep-${++n}`, ledger: a.ledger.id, actor: kp.publicKey, ts: new Date().toISOString(), type: 'event', payload: { enc: false, data: v }, sig: 'A'.repeat(86) };
};

test('F2: a pending WAL entry that violates the structural limits is quarantined; sealing and restart keep working', () => withDir(async (dir) => {
  const a = open(dir);
  const good = mk(a); a.ledger.append(good); a.store.appendPending(good);
  const ledgerId = a.ledger.id;
  await a.close();
  const deep = deepEntry({ ledger: { id: ledgerId } }, 3400);
  assert.throws(() => assertEntryLimits(deep), (e) => e.code === 'ENTRY_LIMITS');
  fs.appendFileSync(path.join(dir, 'pending.wal'), JSON.stringify(deep) + '\n' + '{"id":"huge-1","payload":'  /* 120000 deep: JSON.stringify cannot serialise it */ + '{"a":'.repeat(120000) + '1' + '}'.repeat(120000) + '}\n');
  const b = open(dir);
  assert.deepStrictEqual(b.ledger.pending.map((e) => e.id), [good.id]);
  assert.strictEqual(b.recovery.quarantined.length, 2);
  assert.ok(b.recovery.quarantined.every((q) => /ENTRY_LIMITS/.test(q.reason)));
  const rej = fs.readFileSync(path.join(dir, 'pending.rejected'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.strictEqual(rej.length, 2);
  assert.strictEqual(fs.readFileSync(path.join(dir, 'pending.wal'), 'utf8').trim().split('\n').length, 1);
  const sealed = b.seal(); // the old behaviour: sealing wedged on the poisoned entry
  assert.strictEqual(sealed.entries.length, 1);
  await b.close();
  const c = open(dir); // ... and stayed wedged after every restart
  assert.strictEqual(c.ledger.blocks.length, 2);
  assert.strictEqual(c.recovery.quarantined.length, 0);
  await c.close();
}));

// ---------------------------------------------------------------------------------------------------------------------
test('requireAllowlist without allowedActors refuses to start and releases the lock', () => withDir(async (dir) => {
  assert.throws(() => open(dir, { requireAllowlist: true }), (e) => e.code === 'ALLOWLIST_REQUIRED');
  assert.throws(() => open(dir, { requireAllowlist: true, allowedActors: [] }), (e) => e.code === 'ALLOWLIST_REQUIRED');
  const ok = open(dir, { requireAllowlist: true, allowedActors: [kp.publicKey] });
  await ok.close();
}));

test('F8: a stale lock left by the same pid in a previous incarnation does not stop the service from starting', () => withDir(async (dir) => {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'lock'), JSON.stringify({ pid: process.pid, nonce: '9'.repeat(32), startedAt: new Date().toISOString(), host: os.hostname() }));
  const a = open(dir);
  await a.close();
}));

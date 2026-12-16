'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { randomUUID } = require('node:crypto');
const { openService } = require('../src/service');
const { createServer } = require('../src/server');
const { Ledger } = require('../src/ledger');
const { generateKeyPair, signEntry, encryptPayload } = require('../src/crypto');

const TOKEN = 'test-admin-token-0123456789';
const AUTH = { Authorization: `Bearer ${TOKEN}` };

let CUR = '0'.repeat(64); // ledger id of the service under test (set by harness; tests that open their own service set it too)
function entryFor(kp, over = {}) {
  return signEntry({ id: randomUUID(), ledger: CUR, actor: kp.publicKey, ts: new Date().toISOString(), type: 'event', payload: { enc: false, data: { n: 1 } }, ...over }, kp.privateKey);
}

async function harness(config = {}, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'clearstamp-http-'));
  const svc = openService({ dataDir: dir, config: { adminToken: TOKEN, log: () => {}, ...config } });
  CUR = svc.ledger.id;
  await new Promise((r) => svc.server.listen(0, '127.0.0.1', r));
  const port = svc.server.address().port;
  const call = (method, p, { headers = {}, body, json = true } = {}) => new Promise((resolve, reject) => {
    const data = body === undefined ? null : (typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
    const h = { ...headers };
    if (data !== null && !h['Content-Type']) h['Content-Type'] = 'application/json';
    if (data !== null) h['Content-Length'] = Buffer.byteLength(data);
    const req = http.request({ host: '127.0.0.1', port, method, path: p, headers: h, agent: false }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let parsed = null;
        if (json && text) { try { parsed = JSON.parse(text); } catch { parsed = null; } }
        resolve({ status: res.statusCode, headers: res.headers, text, body: parsed });
      });
    });
    req.on('error', (e) => { if (e.code === 'EPIPE' || e.code === 'ECONNRESET') return; reject(e); });
    if (data !== null) req.write(data);
    req.end();
  });
  try { await fn({ svc, call, dir, port }); } finally { await svc.close(); fs.rmSync(dir, { recursive: true, force: true }); }
}

test('happy path end to end', () => harness({}, async ({ call, svc }) => {
  const kp = generateKeyPair();
  const e = entryFor(kp);
  const r = await call('POST', '/entries', { body: e });
  assert.strictEqual(r.status, 201);
  assert.strictEqual(r.body.id, e.id);
  assert.match(r.body.entryHash, /^[0-9a-f]{64}$/);
  assert.strictEqual(r.body.anomaly && r.body.anomaly.flags.includes('new_actor'), true);
  assert.strictEqual((await call('GET', `/entries/${e.id}/proof`)).status, 404); // not sealed yet
  const s = await call('POST', '/seal', { headers: AUTH });
  assert.strictEqual(s.status, 200);
  assert.deepStrictEqual(Object.keys(s.body).sort(), ['entryCount', 'hash', 'index', 'merkleRoot']);
  assert.strictEqual(s.body.entryCount, 1);
  assert.strictEqual((await call('POST', '/seal', { headers: AUTH })).status, 204);
  const b = await call('GET', `/blocks/${s.body.index}`);
  assert.strictEqual(b.status, 200);
  assert.strictEqual(b.body.entries[0].id, e.id);
  assert.strictEqual(b.body.hash, s.body.hash);
  const p = await call('GET', `/entries/${e.id}/proof`);
  assert.strictEqual(p.status, 200);
  assert.ok(Ledger.verifyProof(p.body));
  assert.strictEqual(p.body.blockHash, s.body.hash);
  const v = await call('GET', '/verify');
  assert.deepStrictEqual([v.body.valid, v.body.errors, v.body.head.index], [true, [], 1]);
  const cp = await call('GET', '/checkpoint');
  assert.strictEqual(cp.body.hash, s.body.hash);
  assert.deepStrictEqual(Object.keys(cp.body).sort(), ['hash', 'index', 'ledger', 'ts']);
  assert.strictEqual(cp.body.ledger, svc.ledger.id); // clients need it to build entries
  assert.deepStrictEqual(Object.keys(p.body).sort(), ['blockHash', 'entryHash', 'header', 'leafIndex', 'merkleRoot', 'proof', 'sig', 'treeSize']);
  assert.strictEqual(Ledger.verifyProofAgainstCheckpoint(p.body, cp.body).anchored, true);
  const list = await call('GET', '/blocks?from=0&limit=1');
  assert.strictEqual(list.body.blocks.length, 1);
  assert.strictEqual(list.body.total, 2);
  assert.strictEqual(list.body.next, 1);
  assert.strictEqual((await call('GET', '/blocks?limit=5000')).body.limit, 100);
  assert.strictEqual((await call('GET', '/blocks?limit=abc')).status, 400);
  assert.strictEqual((await call('GET', '/blocks/99')).status, 404);
  assert.strictEqual((await call('GET', '/blocks/x')).status, 400);
  const h = await call('GET', '/health');
  assert.deepStrictEqual(h.body, { status: 'ok', ledger: svc.ledger.id, allowlist: false });
  assert.strictEqual(svc.ledger.pending.length, 0);
}));

test('security headers on every response, including errors', () => harness({}, async ({ call }) => {
  for (const [m, p] of [['GET', '/health'], ['GET', '/nope'], ['DELETE', '/entries'], ['POST', '/seal']]) {
    const r = await call(m, p);
    assert.strictEqual(r.headers['x-content-type-options'], 'nosniff', `${m} ${p}`);
    assert.strictEqual(r.headers['cache-control'], 'no-store');
    assert.strictEqual(r.headers['content-security-policy'], "default-src 'none'");
  }
}));

test('routes: 404 and 405', () => harness({}, async ({ call }) => {
  assert.strictEqual((await call('GET', '/nope')).status, 404);
  assert.strictEqual((await call('GET', '/entries')).status, 405);
  const r = await call('DELETE', '/blocks');
  assert.strictEqual(r.status, 405);
  assert.strictEqual(r.headers.allow, 'GET');
  assert.strictEqual((await call('GET', '/seal')).status, 405);
  assert.strictEqual((await call('GET', '/__proto__')).status, 404);
  assert.strictEqual((await call('GET', '/entries/%E0%A4%A/proof')).status, 400);
}));

test('oversized body: 413 (declared and streamed)', () => harness({ maxBodyBytes: 1024 }, async ({ call }) => {
  const big = JSON.stringify({ pad: 'x'.repeat(5000) });
  const r = await call('POST', '/entries', { body: big });
  assert.strictEqual(r.status, 413);
  assert.strictEqual(r.body.error.code, 'payload_too_large');
}));

test('chunked oversized body: 413', () => harness({ maxBodyBytes: 1024 }, async ({ port }) => {
  const status = await new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method: 'POST', path: '/entries', headers: { 'Content-Type': 'application/json' }, agent: false }, (res) => { res.resume(); resolve(res.statusCode); });
    req.on('error', (e) => (e.code === 'ECONNRESET' || e.code === 'EPIPE' ? undefined : reject(e)));
    req.write('{"a":"' + 'x'.repeat(600)); req.write('x'.repeat(600)); req.end('"}');
  });
  assert.strictEqual(status, 413);
}));

test('wrong content type: 415', () => harness({}, async ({ call }) => {
  const r = await call('POST', '/entries', { headers: { 'Content-Type': 'text/plain' }, body: '{}' });
  assert.strictEqual(r.status, 415);
  const ok = await call('POST', '/entries', { headers: { 'Content-Type': 'application/json; charset=utf-8' }, body: '{}' });
  assert.strictEqual(ok.status, 400); // got past the content-type gate
}));

test('malformed bodies: 400', () => harness({}, async ({ call }) => {
  assert.strictEqual((await call('POST', '/entries', { body: '{nope' })).body.error.code, 'invalid_json');
  assert.strictEqual((await call('POST', '/entries', { body: '[]' })).status, 400);
  assert.strictEqual((await call('POST', '/entries', { body: { actor: 5 } })).status, 400);
}));

test('bad signature: 400 with machine-readable reason', () => harness({}, async ({ call, svc }) => {
  const kp = generateKeyPair();
  const e = entryFor(kp);
  const r = await call('POST', '/entries', { body: { ...e, payload: { enc: false, data: { n: 2 } } } });
  assert.strictEqual(r.status, 400);
  assert.strictEqual(r.body.error.code, 'invalid_signature');
  assert.strictEqual(svc.ledger.pending.length, 0);
  assert.strictEqual(fs.existsSync(svc.store.pendingPath) ? fs.readFileSync(svc.store.pendingPath, 'utf8') : '', '');
  const skewed = entryFor(kp, { ts: new Date(Date.now() - 3600e3).toISOString() });
  assert.strictEqual((await call('POST', '/entries', { body: skewed })).body.error.code, 'timestamp_skew');
}));

test('duplicate id: 409', () => harness({}, async ({ call }) => {
  const e = entryFor(generateKeyPair());
  assert.strictEqual((await call('POST', '/entries', { body: e })).status, 201);
  const r = await call('POST', '/entries', { body: e });
  assert.strictEqual(r.status, 409);
  assert.strictEqual(r.body.error.code, 'duplicate_id');
}));

test('actor allowlist: 403 for others, 201 for listed', () => {
  const ok = generateKeyPair(); const bad = generateKeyPair();
  return harness({ allowedActors: [ok.publicKey] }, async ({ call }) => {
    assert.strictEqual((await call('POST', '/entries', { body: entryFor(bad) })).status, 403);
    assert.strictEqual((await call('POST', '/entries', { body: entryFor(ok) })).status, 201);
  });
});

test('admin endpoints: 401 without or with wrong token, no leak', () => harness({}, async ({ call }) => {
  for (const [m, p] of [['POST', '/seal'], ['GET', '/anomalies']]) {
    const none = await call(m, p);
    assert.strictEqual(none.status, 401);
    assert.strictEqual(none.headers['www-authenticate'], 'Bearer');
    assert.strictEqual((await call(m, p, { headers: { Authorization: 'Bearer wrong-token-wrong-token' } })).status, 401);
    assert.strictEqual((await call(m, p, { headers: { Authorization: TOKEN } })).status, 401);
    assert.strictEqual((await call(m, p, { headers: { Authorization: `Bearer ${TOKEN}x` } })).status, 401);
  }
  assert.strictEqual((await call('GET', '/anomalies', { headers: AUTH })).status, 200);
}));

test('per-actor rate limit: 429 with Retry-After', () => harness({ rateLimit: { perActor: 3, perIp: 1000 } }, async ({ call }) => {
  const kp = generateKeyPair();
  const other = generateKeyPair();
  const statuses = [];
  let last;
  for (let i = 0; i < 5; i++) { last = await call('POST', '/entries', { body: entryFor(kp) }); statuses.push(last.status); }
  assert.deepStrictEqual(statuses, [201, 201, 201, 429, 429]);
  assert.ok(Number(last.headers['retry-after']) >= 1);
  assert.strictEqual((await call('POST', '/entries', { body: entryFor(other) })).status, 201); // other actors unaffected
}));

test('per-IP rate limit: 429', () => harness({ rateLimit: { perIp: 4, perActor: 100 } }, async ({ call }) => {
  const s = [];
  for (let i = 0; i < 6; i++) s.push((await call('GET', '/health')).status);
  assert.deepStrictEqual(s, [200, 200, 200, 200, 429, 429]);
}));

test('trustProxy uses the X-Forwarded-For hop; ignored otherwise', async () => {
  await harness({ rateLimit: { perIp: 2 } }, async ({ call }) => {
    const s = [];
    for (let i = 0; i < 4; i++) s.push((await call('GET', '/health', { headers: { 'X-Forwarded-For': `10.0.0.${i}` } })).status);
    assert.deepStrictEqual(s, [200, 200, 429, 429]); // spoofed header does not dodge the limit
  });
  await harness({ rateLimit: { perIp: 2 }, trustProxy: true }, async ({ call }) => {
    const s = [];
    for (let i = 0; i < 4; i++) s.push((await call('GET', '/health', { headers: { 'X-Forwarded-For': `10.0.0.${i % 2}` } })).status);
    assert.deepStrictEqual(s, [200, 200, 200, 200]);
  });
});

test('persistence: 201 means the entry is already in the WAL', () => harness({}, async ({ call, svc }) => {
  const e = entryFor(generateKeyPair());
  assert.strictEqual((await call('POST', '/entries', { body: e })).status, 201);
  const wal = fs.readFileSync(svc.store.pendingPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.deepStrictEqual(wal, [e]);
  await call('POST', '/seal', { headers: AUTH });
  assert.strictEqual(fs.readFileSync(svc.store.pendingPath, 'utf8'), '');
  assert.strictEqual(fs.readFileSync(svc.store.blocksPath, 'utf8').trim().split('\n').length, 2);
}));

test('restart persistence: same head, pending recovered, then sealable', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'clearstamp-restart-'));
  try {
    const kp = generateKeyPair();
    const cfg = { adminToken: TOKEN, log: () => {} };
    let head; let e1; let e2;
    {
      const svc = openService({ dataDir: dir, config: cfg });
      CUR = svc.ledger.id;
      e1 = entryFor(kp); e2 = entryFor(kp);
      await new Promise((r) => svc.server.listen(0, '127.0.0.1', r));
      const base = `http://127.0.0.1:${svc.server.address().port}`;
      const post = (b) => fetch(`${base}/entries`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(b) });
      assert.strictEqual((await post(e1)).status, 201);
      assert.strictEqual((await fetch(`${base}/seal`, { method: 'POST', headers: AUTH })).status, 200);
      assert.strictEqual((await post(e2)).status, 201);
      head = svc.ledger.head.hash;
      await svc.close();
    }
    const svc = openService({ dataDir: dir, config: cfg });
    assert.strictEqual(svc.ledger.head.hash, head);
    assert.deepStrictEqual(svc.ledger.pending.map((e) => e.id), [e2.id]);
    await new Promise((r) => svc.server.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${svc.server.address().port}`;
    assert.strictEqual((await fetch(`${base}/seal`, { method: 'POST', headers: AUTH })).status, 200);
    assert.strictEqual((await (await fetch(`${base}/verify`)).json()).valid, true);
    await svc.close();
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('/verify is valid on the live chain; tampering on disk is caught on reload (refuses to start)', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'clearstamp-tamper-'));
  try {
    const cfg = { adminToken: TOKEN, log: () => {} };
    let svc = openService({ dataDir: dir, config: cfg });
    CUR = svc.ledger.id;
    await new Promise((r) => svc.server.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${svc.server.address().port}`;
    await fetch(`${base}/entries`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(entryFor(generateKeyPair())) });
    await fetch(`${base}/seal`, { method: 'POST', headers: AUTH });
    fs.writeFileSync(svc.store.blocksPath, fs.readFileSync(svc.store.blocksPath, 'utf8').replace('"n":1', '"n":7'));
    // the in-memory chain is deep-frozen and unaffected: /verify cannot see disk tampering
    assert.strictEqual((await (await fetch(`${base}/verify`)).json()).valid, true);
    await svc.close();
    assert.throws(() => openService({ dataDir: dir, config: cfg }), (e) => e.code === 'CHAIN_INVALID');
    svc = null;
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('anomaly for a new actor appears in /anomalies (admin only)', () => harness({}, async ({ call }) => {
  const kp = generateKeyPair();
  const e = entryFor(kp);
  const r = await call('POST', '/entries', { body: e });
  assert.deepStrictEqual(r.body.anomaly.flags.includes('new_actor'), true);
  assert.strictEqual(typeof r.body.anomaly.score, 'number');
  const a = await call('GET', '/anomalies?limit=10', { headers: AUTH });
  assert.strictEqual(a.status, 200);
  assert.strictEqual(a.body.anomalies.length, 1);
  assert.strictEqual(a.body.anomalies[0].entryId, e.id);
  assert.ok(a.body.anomalies[0].flags.includes('new_actor'));
  // same actor again: not flagged as new, so no anomaly key when nothing flagged
  const r2 = await call('POST', '/entries', { body: entryFor(kp) });
  assert.strictEqual(r2.status, 201);
  assert.ok(!r2.body.anomaly || !r2.body.anomaly.flags.includes('new_actor'));
  assert.strictEqual((await call('GET', '/anomalies?limit=0', { headers: AUTH })).status, 400);
}));

test('encrypted payloads stay opaque in /blocks responses', () => harness({}, async ({ call }) => {
  const kp = generateKeyPair();
  const key = Buffer.alloc(32, 7);
  const secret = 'TOP-SECRET-PLAINTEXT-MARKER';
  const payload = encryptPayload({ note: secret }, key, { keyId: 'k1' });
  const e = entryFor(kp, { payload });
  assert.strictEqual((await call('POST', '/entries', { body: e })).status, 201);
  const s = await call('POST', '/seal', { headers: AUTH });
  const b = await call('GET', `/blocks/${s.body.index}`);
  assert.strictEqual(b.body.entries[0].payload.enc, true);
  assert.deepStrictEqual(b.body.entries[0].payload, payload);
  const all = [b.text, (await call('GET', '/blocks')).text, (await call('GET', `/entries/${e.id}/proof`)).text, (await call('GET', '/anomalies', { headers: AUTH })).text];
  for (const t of all) { assert.ok(!t.includes(secret)); assert.ok(!t.includes(key.toString('hex'))); assert.ok(!t.includes(key.toString('base64'))); }
}));

test('errors never leak stack traces or paths', () => harness({}, async ({ call, svc }) => {
  svc.ledger.append = () => { throw new Error('boom at /secret/path'); };
  const r = await call('POST', '/entries', { body: entryFor(generateKeyPair()) });
  assert.ok(r.status >= 400);
  assert.ok(!/\/secret|boom|at .*\.js|stack/i.test(r.text));
}));

test('storage failure: 503 and writes disabled, health degraded', () => harness({}, async ({ call, svc }) => {
  svc.store.appendPending = () => { throw new Error('disk full'); };
  const r = await call('POST', '/entries', { body: entryFor(generateKeyPair()) });
  assert.strictEqual(r.status, 503);
  assert.ok(!r.text.includes('disk full'));
  assert.strictEqual((await call('POST', '/entries', { body: entryFor(generateKeyPair()) })).status, 503);
  assert.strictEqual((await call('GET', '/health')).status, 503);
}));

test('createServer refuses a missing or short admin token', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'clearstamp-cs-'));
  const svc = openService({ dataDir: dir, config: { adminToken: TOKEN, log: () => {} } });
  try {
    for (const t of [undefined, '', 'short', 'x'.repeat(15), 12345678901234567]) {
      assert.throws(() => createServer({ ledger: svc.ledger, store: svc.store, detector: svc.detector, anomalyLog: svc.anomalyLog, config: { adminToken: t } }), /adminToken/);
    }
    const s = createServer({ ledger: svc.ledger, store: svc.store, detector: svc.detector, anomalyLog: svc.anomalyLog, config: { adminToken: 'x'.repeat(16) } });
    assert.strictEqual(s.listening, false);
    assert.ok(s.headersTimeout > 0 && s.requestTimeout > 0 && s.keepAliveTimeout > 0 && s.maxHeadersCount > 0);
  } finally { svc.store.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('rate limiter map stays bounded and entries expire', () => {
  const { RateLimiter } = require('../src/server');
  let t = 0;
  const l = new RateLimiter(1000, 5, 50, () => t);
  for (let i = 0; i < 500; i++) l.hit(`k${i}`);
  assert.ok(l.map.size <= 50);
  t = 5000;
  l.hit('fresh');
  assert.ok(l.map.size <= 50);
  assert.strictEqual(l.blocked('k499'), 0);
});

// ---------------------------------------------------------------------------------------------------------------------
// Regression tests for the service-layer findings. Each one attacks the behaviour that was there before.
const { RateLimiter, normalizeIp } = require('../src/server');

const deepBody = (depth) => `{"id":"deep-1","ledger":"${CUR}","actor":"${'a'.repeat(64)}","ts":"${new Date().toISOString()}","type":"event","sig":"${'A'.repeat(86)}","payload":${'{"a":'.repeat(depth)}1${'}'.repeat(depth)}}`;

test('F2: 3400-deep entry is rejected 400 ENTRY_LIMITS first; append, seal and restart still work', () => harness({}, async ({ call, svc, dir }) => {
  const r = await call('POST', '/entries', { body: deepBody(3400) });
  assert.strictEqual(r.status, 400);
  assert.strictEqual(r.body.error.code, 'ENTRY_LIMITS');
  assert.strictEqual(svc.ledger.pending.length, 0);
  assert.strictEqual(fs.existsSync(svc.store.pendingPath) ? fs.readFileSync(svc.store.pendingPath, 'utf8') : '', '');
  assert.strictEqual((await call('GET', '/health')).body.status, 'ok'); // not degraded by one bad entry
  const kp = generateKeyPair();
  const good = entryFor(kp);
  assert.strictEqual((await call('POST', '/entries', { body: good })).status, 201);
  assert.strictEqual((await call('POST', '/seal', { headers: AUTH })).status, 200); // old behaviour: 503 forever
  const head = svc.ledger.head.hash;
  await svc.close();
  const again = openService({ dataDir: dir, config: { adminToken: TOKEN, log: () => {} } });
  assert.strictEqual(again.ledger.head.hash, head);
  assert.ok(again.ledger.proof(good.id));
  await again.close();
}));

test('F2: limits are checked before anything else (before the actor/id checks) and cover width as well as depth', () => harness({}, async ({ call }) => {
  const wide = { ...entryFor(generateKeyPair()), payload: { enc: false, data: Array.from({ length: 10001 }, () => 1) } };
  const r = await call('POST', '/entries', { body: wide, headers: {} });
  assert.strictEqual(r.body.error.code, 'ENTRY_LIMITS');
  const noActor = await call('POST', '/entries', { body: { payload: JSON.parse(`${'{"a":'.repeat(40)}1${'}'.repeat(40)}`) } });
  assert.strictEqual(noActor.body.error.code, 'ENTRY_LIMITS'); // not invalid_entry: limits come first
}));

test('F2: an entry the store cannot serialise is a 400, not a storage failure', () => harness({}, async ({ call, svc }) => {
  svc.store.appendPending = () => { const e = new Error('nope'); e.code = 'RECORD_UNSERIALIZABLE'; throw e; };
  const r = await call('POST', '/entries', { body: entryFor(generateKeyPair()) });
  assert.strictEqual(r.status, 400);
  assert.strictEqual((await call('GET', '/health')).status, 200);
}));

test('F5: ten bad admin tokens do not lock out the VALID token from the same IP', () => harness({}, async ({ call }) => {
  let last;
  for (let i = 0; i < 10; i++) last = await call('POST', '/seal', { headers: { Authorization: 'Bearer nope-nope-nope-nope' } });
  assert.strictEqual(last.status, 401);
  const wrong = await call('POST', '/seal', { headers: { Authorization: 'Bearer nope-nope-nope-nope' } });
  assert.strictEqual(wrong.status, 429); // failures ARE limited...
  assert.ok(Number(wrong.headers['retry-after']) >= 1);
  assert.strictEqual((await call('POST', '/seal', { headers: AUTH })).status, 204); // ...but the valid token is always processed
  assert.strictEqual((await call('GET', '/anomalies', { headers: AUTH })).status, 200);
  assert.strictEqual((await call('GET', '/anomalies')).status, 429); // unauthenticated requests stay blocked
}));

test('F5: the valid admin token is not throttled by the per-IP limiter either', () => harness({ rateLimit: { perIp: 2 } }, async ({ call }) => {
  for (let i = 0; i < 6; i++) assert.strictEqual((await call('GET', '/anomalies', { headers: AUTH })).status, 200);
  assert.strictEqual((await call('GET', '/health')).status, 200);
  assert.strictEqual((await call('GET', '/health')).status, 200);
  assert.strictEqual((await call('GET', '/health')).status, 429);
}));

test('F6: eviction attack: 20000 distinct keys cannot reset a blocked key', () => {
  let t = 0;
  const l = new RateLimiter(60000, 5, 10001, () => t);
  for (let i = 0; i < 6; i++) l.hit('victim');
  assert.ok(l.blocked('victim') > 0);
  for (let i = 0; i < 20000; i++) l.hit(`attacker-${i}`);
  assert.ok(l.map.size <= 10001);
  assert.ok(l.blocked('victim') > 0, 'blocked key was evicted by a key flood');
  assert.ok(l.hit('victim') > 0);
  t = 61000; // expires normally
  assert.strictEqual(l.blocked('victim'), 0);
});

test('F6: a table full of blocked keys refuses NEW keys (429) instead of evicting', () => {
  let t = 0;
  const l = new RateLimiter(60000, 2, 10, () => t);
  for (let i = 0; i < 10; i++) { l.hit(`b${i}`); l.hit(`b${i}`); l.hit(`b${i}`); } // all 10 over the limit
  for (let i = 0; i < 50; i++) assert.ok(l.hit(`new${i}`) > 0);
  assert.strictEqual(l.map.size, 10);
  for (let i = 0; i < 10; i++) assert.ok(l.blocked(`b${i}`) > 0);
  t = 61000;
  assert.strictEqual(l.hit('new-after-expiry'), 0); // recovers once windows expire
});

test('F6: IPv6 is keyed by /64, IPv4-mapped by its IPv4', () => {
  assert.strictEqual(normalizeIp('2001:db8:1:2:aaaa:bbbb:cccc:dddd'), normalizeIp('2001:DB8:1:2::1'));
  assert.notStrictEqual(normalizeIp('2001:db8:1:2::1'), normalizeIp('2001:db8:1:3::1'));
  assert.strictEqual(normalizeIp('::ffff:1.2.3.4'), '1.2.3.4');
  assert.strictEqual(normalizeIp('::1'), normalizeIp('0:0:0:0:ffff::1'));
  assert.strictEqual(normalizeIp('fe80::1%eth0'), normalizeIp('fe80::2'));
});

test('F6: an attacker rotating addresses inside one /64 shares one counter (trustProxy)', () => harness({ rateLimit: { perIp: 2 }, trustProxy: true }, async ({ call }) => {
  const s = [];
  for (let i = 1; i <= 4; i++) s.push((await call('GET', '/health', { headers: { 'X-Forwarded-For': `2001:db8:0:1::${i}` } })).status);
  assert.deepStrictEqual(s, [200, 200, 429, 429]);
  assert.strictEqual((await call('GET', '/health', { headers: { 'X-Forwarded-For': '2001:db8:0:2::1' } })).status, 200); // another /64
}));

test('F6: global appends cap stops random-actor flooding that evades per-actor limits', () => harness({ rateLimit: { global: 3, perActor: 100, perIp: 1000 } }, async ({ call, svc }) => {
  const s = [];
  for (let i = 0; i < 5; i++) s.push((await call('POST', '/entries', { body: entryFor(generateKeyPair()) })).status);
  assert.deepStrictEqual(s, [201, 201, 201, 429, 429]);
  assert.strictEqual(svc.ledger.pending.length, 3);
}));

test('F6: global cap defaults to 600 per window', () => harness({ rateLimit: { perActor: 100000, perIp: 100000 } }, async ({ call }) => {
  const kp = generateKeyPair();
  const e = entryFor(kp);
  // bodies that fail fast still count against the global cap; 600 allowed, the 601st is refused
  let last;
  for (let i = 0; i < 601; i++) last = await call('POST', '/entries', { body: { ...e, sig: 'A'.repeat(86) } });
  assert.strictEqual(last.status, 429);
}));

test('trustProxy=false ignores X-Forwarded-For entirely; trustProxy=true uses the LAST hop', async () => {
  await harness({ rateLimit: { perIp: 2 } }, async ({ call }) => {
    const s = [];
    for (let i = 0; i < 4; i++) s.push((await call('GET', '/health', { headers: { 'X-Forwarded-For': `203.0.113.${i}, 198.51.100.${i}` } })).status);
    assert.deepStrictEqual(s, [200, 200, 429, 429]);
  });
  await harness({ rateLimit: { perIp: 2 }, trustProxy: true }, async ({ call }) => {
    const s = [];
    for (let i = 0; i < 4; i++) s.push((await call('GET', '/health', { headers: { 'X-Forwarded-For': `203.0.113.${i}, 198.51.100.7` } })).status);
    assert.deepStrictEqual(s, [200, 200, 429, 429]); // client-supplied first hops cannot dodge the limit
  });
});

test('F7: /verify result is cached by (head, block count); a seal invalidates it; no recompute otherwise', () => harness({ rateLimit: { verify: 100 } }, async ({ call, svc }) => {
  assert.strictEqual(svc.server.stats.verifyComputations, 0);
  const a = await call('GET', '/verify');
  const b = await call('GET', '/verify');
  assert.deepStrictEqual(a.body, b.body);
  assert.strictEqual(a.body.valid, true);
  assert.strictEqual(svc.server.stats.verifyComputations, 1); // old behaviour: 2
  await call('POST', '/entries', { body: entryFor(generateKeyPair()) });
  await call('GET', '/verify');
  assert.strictEqual(svc.server.stats.verifyComputations, 1); // pending entries do not change the sealed chain
  await call('POST', '/seal', { headers: AUTH });
  const c = await call('GET', '/verify');
  assert.strictEqual(svc.server.stats.verifyComputations, 2);
  assert.strictEqual(c.body.head.index, 1);
  await call('GET', '/verify');
  assert.strictEqual(svc.server.stats.verifyComputations, 2);
}));

test('F7: concurrent /verify requests share one computation', () => harness({ rateLimit: { verify: 100 } }, async ({ call, svc }) => {
  const rs = await Promise.all(Array.from({ length: 8 }, () => call('GET', '/verify')));
  assert.ok(rs.every((r) => r.status === 200 && r.body.valid));
  assert.strictEqual(svc.server.stats.verifyComputations, 1);
}));

test('F7: /verify has its own tighter per-IP limit (default 6), cached or not; admin token exempt', () => harness({}, async ({ call }) => {
  const s = [];
  for (let i = 0; i < 8; i++) s.push((await call('GET', '/verify')).status);
  assert.deepStrictEqual(s, [200, 200, 200, 200, 200, 200, 429, 429]);
  assert.strictEqual((await call('GET', '/verify', { headers: AUTH })).status, 200);
  assert.strictEqual((await call('GET', '/health')).status, 200); // other endpoints unaffected
}));

test('F9: appendBlock fails after the in-memory seal: nothing non-durable is served, writes are refused, health degraded', () => harness({}, async ({ call, svc }) => {
  const genesis = svc.ledger.head.hash;
  const e = entryFor(generateKeyPair());
  assert.strictEqual((await call('POST', '/entries', { body: e })).status, 201);
  svc.store.appendBlock = () => { throw new Error('EIO'); };
  const s = await call('POST', '/seal', { headers: AUTH });
  assert.strictEqual(s.status, 503);
  assert.strictEqual(svc.ledger.head.index, 1); // memory is ahead of disk
  const cp = await call('GET', '/checkpoint');
  assert.deepStrictEqual([cp.body.index, cp.body.hash, cp.body.ledger], [0, genesis, svc.ledger.id]); // old behaviour: index 1
  const list = await call('GET', '/blocks');
  assert.strictEqual(list.body.total, 1);
  assert.strictEqual((await call('GET', '/blocks/1')).status, 404);
  assert.strictEqual((await call('GET', `/entries/${e.id}/proof`)).status, 404);
  const v = await call('GET', '/verify');
  assert.strictEqual(v.body.head.index, 0);
  assert.strictEqual((await call('POST', '/entries', { body: entryFor(generateKeyPair()) })).status, 503);
  assert.strictEqual((await call('POST', '/seal', { headers: AUTH })).status, 503);
  const h = await call('GET', '/health');
  assert.deepStrictEqual([h.status, h.body.status], [503, 'degraded']);
}));

test('F9: WAL rewrite failing after a durable block: the block stays served, the service degrades', () => harness({}, async ({ call, svc }) => {
  const e = entryFor(generateKeyPair());
  await call('POST', '/entries', { body: e });
  svc.store.rewritePendingAfterSeal = () => { throw new Error('EIO'); };
  assert.strictEqual((await call('POST', '/seal', { headers: AUTH })).status, 503);
  assert.strictEqual((await call('GET', '/checkpoint')).body.index, 1); // block line was fsynced: it is durable
  assert.strictEqual((await call('GET', '/health')).body.status, 'degraded');
}));

test('F9: an entry whose WAL write failed is not acknowledged, is never sealed, and is never served', () => harness({}, async ({ call, svc }) => {
  const e = entryFor(generateKeyPair());
  svc.store.appendPending = () => { throw new Error('EIO'); };
  assert.strictEqual((await call('POST', '/entries', { body: e })).status, 503);
  assert.strictEqual((await call('POST', '/seal', { headers: AUTH })).status, 503);
  assert.strictEqual((await call('GET', `/entries/${e.id}/proof`)).status, 404);
  assert.strictEqual((await call('GET', '/blocks')).body.total, 1);
}));

test('F14: request targets that are not origin-form paths are rejected 400 (//x/entries was routed as /entries)', () => harness({}, async ({ call, svc }) => {
  const e = entryFor(generateKeyPair());
  for (const p of ['//x/entries', '///entries', '/\\x/entries', '/', 'entries', '*', 'http://evil.example/entries']) {
    const r = await call('POST', p, { body: e });
    assert.strictEqual(r.status, 400, p);
    if (r.body) assert.strictEqual(r.body.error.code, 'bad_request', p); // (some targets are already refused by the HTTP parser)
  }
  assert.strictEqual(svc.ledger.pending.length, 0);
  assert.strictEqual((await call('POST', '/entries', { body: e })).status, 201);
  assert.strictEqual((await call('GET', '/blocks?from=0')).status, 200);
}));

test('disk fill: maxStoreBytes makes writes 507, /health shows full; 0 means unlimited', async () => {
  await harness({ maxStoreBytes: 2500, rateLimit: { perActor: 1000, global: 1000 } }, async ({ call, svc }) => {
    const kp = generateKeyPair();
    let status; let n = 0;
    do { status = (await call('POST', '/entries', { body: entryFor(kp) })).status; n++; } while (status === 201 && n < 50);
    assert.strictEqual(status, 507);
    assert.ok(n > 1 && n < 50);
    assert.ok(svc.store.usedBytes() <= 2500, `used ${svc.store.usedBytes()}`);
    const h = await call('GET', '/health');
    assert.deepStrictEqual([h.status, h.body.status], [507, 'full']);
    assert.strictEqual((await call('POST', '/seal', { headers: AUTH })).status, 507);
    assert.strictEqual((await call('GET', '/checkpoint')).status, 200); // reads keep working
  });
  await harness({ maxStoreBytes: 0 }, async ({ call }) => {
    for (let i = 0; i < 5; i++) assert.strictEqual((await call('POST', '/entries', { body: entryFor(generateKeyPair()) })).status, 201);
  });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'clearstamp-cfg-'));
  const svc = openService({ dataDir: dir, config: { adminToken: TOKEN, log: () => {} } });
  try {
    assert.throws(() => createServer({ ledger: svc.ledger, store: svc.store, config: { adminToken: TOKEN, maxStoreBytes: -1 } }), /maxStoreBytes/);
    assert.throws(() => createServer({ ledger: svc.ledger, store: svc.store, config: { adminToken: TOKEN, maxStoreBytes: 1.5 } }), /maxStoreBytes/);
  } finally { await svc.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('allowlist: /health exposes only a boolean; requireAllowlist makes createServer refuse an empty allowlist', async () => {
  const kp = generateKeyPair();
  await harness({ allowedActors: [kp.publicKey] }, async ({ call }) => {
    const h = await call('GET', '/health');
    assert.strictEqual(h.body.allowlist, true);
    assert.ok(!h.text.includes(kp.publicKey));
  });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'clearstamp-cfg-'));
  const svc = openService({ dataDir: dir, config: { adminToken: TOKEN, log: () => {} } });
  try {
    for (const allowedActors of [undefined, []]) {
      assert.throws(() => createServer({ ledger: svc.ledger, store: svc.store, config: { adminToken: TOKEN, requireAllowlist: true, allowedActors } }), /requireAllowlist/);
    }
    createServer({ ledger: svc.ledger, store: svc.store, config: { adminToken: TOKEN, requireAllowlist: true, allowedActors: [kp.publicKey] } });
    createServer({ ledger: svc.ledger, store: svc.store, config: { adminToken: TOKEN } }); // default: not required
  } finally { await svc.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('entry for another ledger or without a ledger field: 400 wrong_ledger', () => harness({}, async ({ call }) => {
  const kp = generateKeyPair();
  assert.strictEqual((await call('POST', '/entries', { body: entryFor(kp, { ledger: 'b'.repeat(64) }) })).body.error.code, 'wrong_ledger');
  const { ledger, ...rest } = entryFor(kp); // eslint-disable-line no-unused-vars
  assert.strictEqual((await call('POST', '/entries', { body: rest })).status, 400);
  assert.strictEqual((await call('POST', '/entries', { body: { ...entryFor(kp), extra: 1 } })).body.error.code, 'unknown_field');
}));

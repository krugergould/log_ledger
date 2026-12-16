'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync, spawn } = require('node:child_process');
const { FileStore } = require('../src/store');
const { Ledger } = require('../src/ledger');
const { generateKeyPair, signEntry } = require('../src/crypto');

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'clearstamp-store-'));
const rm = (d) => fs.rmSync(d, { recursive: true, force: true });
const kp = generateKeyPair();
let n = 0;
const LEDGER = new Ledger().id; // entries that are only written to the WAL need any well-formed ledger id
const entry = (l) => signEntry({ id: `e-${++n}-${Date.now()}`, ledger: l ? l.id : LEDGER, actor: kp.publicKey, ts: new Date().toISOString(), type: 'event', payload: { enc: false, data: { n } } }, kp.privateKey);

function withStore(fn) {
  const dir = tmp();
  const s = new FileStore(dir).open();
  try { return fn(s, dir); } finally { s.close(); rm(dir); }
}

test('permissions: dir 0700, files 0600', () => withStore((s, dir) => {
  const l = new Ledger();
  s.appendBlock(l.blocks[0]); s.appendPending(entry()); s.saveAnomalyState({ v: 1, actors: [] });
  assert.strictEqual(fs.statSync(dir).mode & 0o777, 0o700);
  for (const f of ['blocks.jsonl', 'pending.wal', 'anomaly.json', 'lock']) assert.strictEqual(fs.statSync(path.join(dir, f)).mode & 0o777, 0o600, f);
}));

test('blocks round trip and validate', () => withStore((s) => {
  const l = new Ledger();
  l.append(entry(l)); l.seal();
  l.blocks.forEach((b) => s.appendBlock(b));
  const loaded = s.loadBlocks();
  assert.deepStrictEqual(loaded, JSON.parse(JSON.stringify(l.blocks)));
  assert.ok(Ledger.validate(loaded).valid);
}));

test('empty store loads nothing', () => withStore((s) => {
  assert.deepStrictEqual(s.loadBlocks(), []);
  assert.deepStrictEqual(s.loadPending(), { entries: [], truncatedTail: false });
  assert.strictEqual(s.loadAnomalyState(), null);
}));

test('blocks.jsonl: truncated last line throws with line number', () => withStore((s, dir) => {
  const l = new Ledger(); l.append(entry(l)); l.seal();
  l.blocks.forEach((b) => s.appendBlock(b));
  const f = path.join(dir, 'blocks.jsonl');
  const text = fs.readFileSync(f, 'utf8');
  fs.writeFileSync(f, text.slice(0, text.length - 20));
  assert.throws(() => s.loadBlocks(), (e) => e.code === 'STORE_CORRUPT' && e.line === 2 && /line 2/.test(e.message));
}));

test('blocks.jsonl: garbage in the middle throws, never skipped', () => withStore((s, dir) => {
  const l = new Ledger(); s.appendBlock(l.blocks[0]);
  fs.appendFileSync(path.join(dir, 'blocks.jsonl'), 'not json\n');
  s.appendBlock(l.blocks[0]);
  assert.throws(() => s.loadBlocks(), /line 2/);
}));

test('blocks.jsonl: complete JSON missing only its newline still throws', () => withStore((s, dir) => {
  const l = new Ledger();
  fs.writeFileSync(path.join(dir, 'blocks.jsonl'), JSON.stringify(l.blocks[0]));
  assert.throws(() => s.loadBlocks(), /line 1.*partial/);
}));

test('pending.wal: append, load, truncated tail recovered and repaired', () => withStore((s, dir) => {
  const a = entry(); const b = entry();
  s.appendPending(a); s.appendPending(b);
  const f = path.join(dir, 'pending.wal');
  fs.appendFileSync(f, '{"id":"half","actor":"ab');
  const r = s.loadPending();
  assert.strictEqual(r.truncatedTail, true);
  assert.deepStrictEqual(r.entries, [a, b]);
  // file was repaired: next append does not glue onto the fragment
  const c = entry(); s.appendPending(c);
  const r2 = s.loadPending();
  assert.strictEqual(r2.truncatedTail, false);
  assert.deepStrictEqual(r2.entries, [a, b, c]);
}));

test('pending.wal: corruption in a complete line throws', () => withStore((s, dir) => {
  s.appendPending(entry());
  fs.appendFileSync(path.join(dir, 'pending.wal'), 'garbage\n');
  s.appendPending(entry());
  assert.throws(() => s.loadPending(), /pending\.wal line 2/);
}));

test('pending.wal: newline-terminated bad LAST line is corruption, not a crash artifact', () => withStore((s, dir) => {
  s.appendPending(entry());
  fs.appendFileSync(path.join(dir, 'pending.wal'), '{bad}\n');
  assert.throws(() => s.loadPending(), /line 2/);
}));

test('rewritePendingAfterSeal keeps only unsealed; clearPending empties', () => withStore((s) => {
  const a = entry(); const b = entry(); const c = entry();
  [a, b, c].forEach((e) => s.appendPending(e));
  s.rewritePendingAfterSeal([a.id, b.id]);
  assert.deepStrictEqual(s.loadPending().entries, [c]);
  s.clearPending();
  assert.deepStrictEqual(s.loadPending().entries, []);
  assert.deepStrictEqual(fs.readdirSync(s.dir).filter((f) => f.includes('.tmp-')), []);
}));

test('anomaly state: atomic save/load; corrupt file throws', () => withStore((s, dir) => {
  s.saveAnomalyState({ v: 1, actors: [] });
  assert.deepStrictEqual(s.loadAnomalyState(), { v: 1, actors: [] });
  fs.writeFileSync(path.join(dir, 'anomaly.json'), '{oops');
  assert.throws(() => s.loadAnomalyState());
}));

test('lock: second open in a live process refused; close releases; stale pid lock is reclaimed', () => {
  const dir = tmp();
  try {
    const a = new FileStore(dir).open();
    assert.throws(() => new FileStore(dir).open(), (e) => e.code === 'STORE_LOCKED');
    a.close();
    assert.ok(!fs.existsSync(path.join(dir, 'lock')));
    const dead = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))']);
    fs.writeFileSync(path.join(dir, 'lock'), dead.stdout.toString());
    const b = new FileStore(dir).open();
    assert.strictEqual(JSON.parse(fs.readFileSync(path.join(dir, 'lock'), 'utf8')).pid, process.pid);
    b.close();
    fs.writeFileSync(path.join(dir, 'lock'), 'garbage');
    assert.throws(() => new FileStore(dir).open(), (e) => e.code === 'STORE_LOCKED');
  } finally { rm(dir); }
});

test('writes after close are refused', () => {
  const dir = tmp();
  try {
    const s = new FileStore(dir).open(); s.close();
    assert.throws(() => s.appendPending(entry()), (e) => e.code === 'STORE_CLOSED');
  } finally { rm(dir); }
});

// ---------------------------------------------------------------------------------------------------------------------
// F8 / F13: lock file { pid, nonce, startedAt, host }
const lockInfo = (over = {}) => JSON.stringify({ pid: process.pid, nonce: 'f'.repeat(32), startedAt: new Date().toISOString(), host: os.hostname(), ...over });
const lockFiles = (dir) => fs.readdirSync(dir).filter((f) => f.startsWith('lock'));

test('F8: lock file is JSON { pid, nonce, startedAt, host }', () => withStore((s, dir) => {
  const l = JSON.parse(fs.readFileSync(path.join(dir, 'lock'), 'utf8'));
  assert.deepStrictEqual(Object.keys(l).sort(), ['host', 'nonce', 'pid', 'startedAt']);
  assert.strictEqual(l.pid, process.pid);
  assert.strictEqual(l.nonce, s.nonce);
  assert.strictEqual(l.host, os.hostname());
}));

test('F8: stale lock naming OUR OWN pid with a foreign nonce (container restart, node is PID 1) is reclaimed', () => {
  const dir = tmp();
  try {
    fs.writeFileSync(path.join(dir, 'lock'), lockInfo()); // old code: "pid alive => locked" forever
    const s = new FileStore(dir).open();
    assert.strictEqual(JSON.parse(fs.readFileSync(path.join(dir, 'lock'), 'utf8')).nonce, s.nonce);
    assert.deepStrictEqual(lockFiles(dir), ['lock']); // tombstone cleaned up
    s.close();
    assert.ok(!fs.existsSync(path.join(dir, 'lock')));
  } finally { rm(dir); }
});

test('F8: lock from another host is stale even if its pid is alive; legacy numeric lock of a live foreign pid still refuses', () => {
  const dir = tmp();
  const child = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], { stdio: 'ignore' });
  try {
    fs.writeFileSync(path.join(dir, 'lock'), lockInfo({ pid: child.pid, host: 'some-other-container' }));
    const s = new FileStore(dir).open();
    s.close();
    fs.writeFileSync(path.join(dir, 'lock'), String(child.pid)); // legacy format, live pid
    assert.throws(() => new FileStore(dir).open(), (e) => e.code === 'STORE_LOCKED');
  } finally { child.kill('SIGKILL'); rm(dir); }
});

test('F8: a live foreign lock (other process, same host) refuses and is left untouched', () => {
  const dir = tmp();
  const child = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], { stdio: 'ignore' });
  try {
    const content = lockInfo({ pid: child.pid, nonce: 'a'.repeat(32) });
    fs.writeFileSync(path.join(dir, 'lock'), content);
    assert.throws(() => new FileStore(dir).open(), (e) => e.code === 'STORE_LOCKED' && e.pid === child.pid);
    assert.strictEqual(fs.readFileSync(path.join(dir, 'lock'), 'utf8'), content);
    assert.deepStrictEqual(lockFiles(dir), ['lock']);
  } finally { child.kill('SIGKILL'); rm(dir); }
});

test('F8/F13: two FileStore instances racing in one process (Promise.all) never both succeed, with a fresh or a stale lock', async () => {
  for (const stale of [false, true]) {
    const dir = tmp();
    try {
      if (stale) fs.writeFileSync(path.join(dir, 'lock'), lockInfo());
      const r = await Promise.all([0, 1].map(async () => { try { return new FileStore(dir).open(); } catch (e) { return e; } }));
      const ok = r.filter((x) => x instanceof FileStore);
      const bad = r.filter((x) => x instanceof Error);
      assert.strictEqual(ok.length, 1, `stale=${stale}`);
      assert.strictEqual(bad.length, 1);
      assert.strictEqual(bad[0].code, 'STORE_LOCKED');
      assert.strictEqual(JSON.parse(fs.readFileSync(path.join(dir, 'lock'), 'utf8')).nonce, ok[0].nonce); // the winner's lock survived the loser
      ok[0].close();
    } finally { rm(dir); }
  }
});

test('F13: separate processes racing to reclaim one stale lock: exactly one wins, nobody deletes the winner\'s fresh lock', async () => {
  const dir = tmp();
  try {
    const dead = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))']);
    fs.writeFileSync(path.join(dir, 'lock'), lockInfo({ pid: Number(dead.stdout.toString()) }));
    const code = `
      const { FileStore } = require(${JSON.stringify(path.resolve(__dirname, '../src/store'))});
      const at = Number(process.argv[1]);
      while (Date.now() < at) {} // start together
      try { new FileStore(${JSON.stringify(dir)}).open(); console.log('OPEN'); setTimeout(() => {}, 1500); }
      catch (e) { console.log(e.code); }`;
    const at = Date.now() + 400;
    const outs = await Promise.all([0, 1, 2].map(() => new Promise((resolve) => {
      const c = spawn(process.execPath, ['-e', code, String(at)], { stdio: ['ignore', 'pipe', 'inherit'] });
      let o = ''; c.stdout.on('data', (d) => { o += d; }); c.on('close', () => resolve(o.trim()));
    })));
    assert.strictEqual(outs.filter((o) => o === 'OPEN').length, 1, outs.join(','));
    assert.strictEqual(outs.filter((o) => o === 'STORE_LOCKED').length, 2, outs.join(','));
  } finally { rm(dir); }
});

test('F13: 3 processes x 30 rounds racing one stale lock each: never more than one OPEN per round, never zero', async () => {
  const ROUNDS = 30;
  const dirs = Array.from({ length: ROUNDS }, tmp);
  try {
    const dead = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))']);
    for (const d of dirs) fs.writeFileSync(path.join(d, 'lock'), lockInfo({ pid: Number(dead.stdout.toString()) }));
    const code = `
      const { FileStore } = require(${JSON.stringify(path.resolve(__dirname, '../src/store'))});
      const dirs = ${JSON.stringify(dirs)}; const t0 = Number(process.argv[1]); const held = [];
      dirs.forEach((d, r) => {
        while (Date.now() < t0 + r * 40) {} // all processes start every round together
        try { held.push(new FileStore(d).open()); console.log(r + ':OPEN'); } catch (e) { console.log(r + ':' + e.code); }
      });
      process.stdin.resume(); // stay alive (and keep every lock live) until the parent has all results`;
    const t0 = Date.now() + 500;
    const kids = [];
    let done = 0;
    const outs = await Promise.all([0, 1, 2].map(() => new Promise((resolve) => {
      const c = spawn(process.execPath, ['-e', code, String(t0)], { stdio: ['pipe', 'pipe', 'inherit'] });
      kids.push(c);
      let o = '';
      c.stdout.on('data', (d) => {
        o += d;
        if (o.trim().split('\n').length === ROUNDS) { done++; if (done === 3) kids.forEach((k) => k.stdin.end()); }
      });
      c.on('close', () => resolve(o.trim().split('\n')));
    })));
    for (let r = 0; r < ROUNDS; r++) {
      const res = outs.map((o) => o.find((l) => l.startsWith(`${r}:`)));
      assert.strictEqual(res.filter((x) => x === `${r}:OPEN`).length, 1, `round ${r}: ${res.join(',')}`);
      assert.strictEqual(res.filter((x) => x === `${r}:STORE_LOCKED`).length, 2, `round ${r}: ${res.join(',')}`);
      assert.deepStrictEqual(lockFiles(dirs[r]), ['lock'], `round ${r}: leftover guard/temp files`);
    }
  } finally { dirs.forEach(rm); }
});

// ---------------------------------------------------------------------------------------------------------------------
// O_NOFOLLOW
const canSymlink = (() => { const d = tmp(); try { fs.symlinkSync(d, path.join(d, 'x')); return true; } catch { return false; } finally { rm(d); } })();
const nofollow = canSymlink && fs.constants.O_NOFOLLOW !== undefined;

test('symlink planted in the data dir is refused for reads and appends, never followed', { skip: !nofollow }, () => withStore((s, dir) => {
  const victim = path.join(dir, '..', `victim-${process.pid}-${Date.now()}`);
  fs.writeFileSync(victim, 'precious\n');
  try {
    for (const [name, op] of [
      ['blocks.jsonl', () => s.appendBlock(new Ledger().blocks[0])],
      ['pending.wal', () => s.appendPending(entry())],
      ['pending.rejected', () => s.quarantine(entry(), 'x')],
    ]) {
      fs.symlinkSync(victim, path.join(dir, name));
      assert.throws(op, (e) => e.code === 'ELOOP', name);
      fs.unlinkSync(path.join(dir, name));
    }
    fs.symlinkSync(victim, path.join(dir, 'blocks.jsonl'));
    assert.throws(() => s.loadBlocks(), (e) => e.code === 'ELOOP');
    fs.unlinkSync(path.join(dir, 'blocks.jsonl'));
    fs.symlinkSync(victim, path.join(dir, 'anomaly.json'));
    assert.throws(() => s.loadAnomalyState(), (e) => e.code === 'ELOOP');
    // atomic rewrite replaces a planted link with a regular file instead of writing through it
    fs.symlinkSync(victim, path.join(dir, 'pending.wal'));
    s.rewritePending([]);
    assert.ok(!fs.lstatSync(path.join(dir, 'pending.wal')).isSymbolicLink());
    assert.strictEqual(fs.readFileSync(victim, 'utf8'), 'precious\n');
  } finally { fs.rmSync(victim, { force: true }); }
}));

test('record that cannot be serialised: RECORD_UNSERIALIZABLE, file untouched, store stays usable', () => withStore((s, dir) => {
  const cyc = {}; cyc.self = cyc;
  assert.throws(() => s.appendPending(cyc), (e) => e.code === 'RECORD_UNSERIALIZABLE');
  assert.throws(() => s.appendBlock(cyc), (e) => e.code === 'RECORD_UNSERIALIZABLE');
  assert.ok(!fs.existsSync(path.join(dir, 'pending.wal')));
  s.appendPending(entry());
  assert.strictEqual(s.loadPending().entries.length, 1);
}));

test('usedBytes sums the data files', () => withStore((s) => {
  assert.strictEqual(s.usedBytes(), 0);
  s.appendPending(entry());
  assert.strictEqual(s.usedBytes(), fs.statSync(s.pendingPath).size);
}));

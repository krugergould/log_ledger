'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const { randomBytes } = require('node:crypto');
const { Ledger } = require('../src/ledger');
const { verifyEntry, signEntry, generateKeyPair, isAcceptableActor, loadKeystore } = require('../src/crypto');
const { randomUUID } = require('node:crypto');

const BIN = path.join(__dirname, '..', 'bin', 'clearstamp.js');
const PASS = 'correct horse battery staple';
const TOKEN = 'test-admin-token-0123456789abcdef';

function tmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'clearstamp-cli-'));
}

function childEnv(extra = {}) {
  const env = { ...process.env };
  delete env.KRUGER_ADMIN_TOKEN;
  delete env.KRUGER_PASSPHRASE;
  return { ...env, KRUGER_PASSPHRASE: PASS, ...extra };
}

function run(args, env = {}) {
  const r = spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', env: childEnv(env), timeout: 60000, stdin: 'ignore' });
  let json;
  try { json = JSON.parse(r.stdout); } catch { json = undefined; }
  return { status: r.status, stdout: r.stdout, stderr: r.stderr, json };
}

function keygen(dir, name = 'alice.keystore') {
  const ks = path.join(dir, name);
  const r = run(['keygen', '--out', ks]);
  assert.strictEqual(r.status, 0, r.stderr);
  return { ks, actor: r.json.actor };
}

const LEDGER = 'a'.repeat(64);

function appendToFile(dir, ks, outName, extra = [], data = '{"hello":"world"}', ledger = LEDGER) {
  const file = path.join(dir, outName);
  const r = run(['append', '--keystore', ks, '--type', 'test.event', '--data', data, '--ledger', ledger, '--out', file, ...extra]);
  return { r, file };
}

const readJson = (f) => JSON.parse(fs.readFileSync(f, 'utf8'));

test('keygen creates a keystore and prints only the actor id; refuses to overwrite', () => {
  const dir = tmp();
  const ks = path.join(dir, 'k.keystore');
  const r = run(['keygen', '--out', ks]);
  assert.strictEqual(r.status, 0, r.stderr);
  assert.match(r.json.actor, /^[0-9a-f]{64}$/);
  assert.ok(!r.stdout.includes(PASS));
  assert.ok(!fs.readFileSync(ks, 'utf8').includes(PASS));
  if (process.platform !== 'win32') assert.strictEqual(fs.statSync(ks).mode & 0o777, 0o600);

  const before = fs.readFileSync(ks, 'utf8');
  const r2 = run(['keygen', '--out', ks]);
  assert.notStrictEqual(r2.status, 0);
  assert.match(r2.stderr, /overwrite/);
  assert.strictEqual(fs.readFileSync(ks, 'utf8'), before);
});

test('keygen without a passphrase source fails instead of hanging', () => {
  const dir = tmp();
  const r = run(['keygen', '--out', path.join(dir, 'k')], { KRUGER_PASSPHRASE: '' });
  assert.notStrictEqual(r.status, 0);
  assert.match(r.stderr, /KRUGER_PASSPHRASE/);
});

test('keygen then append to file produces a valid signed entry', () => {
  const dir = tmp();
  const { ks, actor } = keygen(dir);
  const { r, file } = appendToFile(dir, ks, 'e.json');
  assert.strictEqual(r.status, 0, r.stderr);
  const entry = readJson(file);
  assert.ok(verifyEntry(entry));
  assert.strictEqual(entry.actor, actor);
  assert.strictEqual(entry.type, 'test.event');
  assert.deepStrictEqual(entry.payload, { enc: false, data: { hello: 'world' } });
  assert.strictEqual(entry.ledger, LEDGER);
  assert.deepStrictEqual(Object.keys(entry).sort(), ['actor', 'id', 'ledger', 'payload', 'sig', 'ts', 'type']);
  assert.match(entry.id, /^[0-9a-f-]{36}$/);
  assert.ok(Math.abs(Date.parse(entry.ts) - Date.now()) < 60000);
  assert.strictEqual(r.json.id, entry.id);
  // wrong passphrase fails without leaking it
  const bad = run(['append', '--keystore', ks, '--type', 't', '--data', '{}', '--ledger', LEDGER, '--out', path.join(dir, 'x.json')], { KRUGER_PASSPHRASE: 'wrong passphrase!' });
  assert.notStrictEqual(bad.status, 0);
  assert.ok(!bad.stderr.includes('wrong passphrase!'));
  assert.ok(!fs.existsSync(path.join(dir, 'x.json')));
});

test('append reads --data from @file and rejects invalid JSON', () => {
  const dir = tmp();
  const { ks } = keygen(dir);
  const df = path.join(dir, 'data.json');
  fs.writeFileSync(df, '{"from":"file","n":[1,2]}');
  const { r, file } = appendToFile(dir, ks, 'e.json', [], `@${df}`);
  assert.strictEqual(r.status, 0, r.stderr);
  assert.deepStrictEqual(readJson(file).payload.data, { from: 'file', n: [1, 2] });
  const bad = appendToFile(dir, ks, 'e2.json', [], '{not json');
  assert.notStrictEqual(bad.r.status, 0);
  assert.match(bad.r.stderr, /valid JSON/);
});

test('encrypted append then decrypt roundtrip (hex key file and raw key file)', () => {
  const dir = tmp();
  const { ks } = keygen(dir);
  const key = randomBytes(32);
  const hexKey = path.join(dir, 'key.hex');
  const rawKey = path.join(dir, 'key.bin');
  fs.writeFileSync(hexKey, `${key.toString('hex')}\n`);
  fs.writeFileSync(rawKey, key);
  const secret = { ssn: 'top-secret-value-123' };

  for (const kf of [hexKey, rawKey]) {
    const { r, file } = appendToFile(dir, ks, `enc-${path.basename(kf)}.json`, ['--encrypt-key-file', kf, '--key-id', 'k1'], JSON.stringify(secret));
    assert.strictEqual(r.status, 0, r.stderr);
    const text = fs.readFileSync(file, 'utf8');
    assert.ok(!text.includes('top-secret-value-123'), 'plaintext must not appear in the entry');
    const entry = JSON.parse(text);
    assert.ok(verifyEntry(entry));
    assert.strictEqual(entry.payload.enc, true);
    assert.strictEqual(entry.payload.alg, 'aes-256-gcm');
    assert.strictEqual(entry.payload.keyId, 'k1');
    const d = run(['decrypt', '--entry', file, '--key-file', kf]);
    assert.strictEqual(d.status, 0, d.stderr);
    assert.deepStrictEqual(d.json, secret);
  }

  // wrong key fails cleanly
  const other = path.join(dir, 'other.hex');
  fs.writeFileSync(other, randomBytes(32).toString('hex'));
  const { file } = appendToFile(dir, ks, 'enc3.json', ['--encrypt-key-file', hexKey], JSON.stringify(secret));
  const bad = run(['decrypt', '--entry', file, '--key-file', other]);
  assert.notStrictEqual(bad.status, 0);
  assert.match(bad.stderr, /decryption failed/);
  assert.strictEqual(bad.stdout, '');

  // tampered ciphertext is rejected (signature check first)
  const tampered = readJson(file);
  tampered.payload.ct = tampered.payload.ct.replace(/^./, (c) => (c === 'A' ? 'B' : 'A'));
  const tf = path.join(dir, 'tampered.json');
  fs.writeFileSync(tf, JSON.stringify(tampered));
  assert.notStrictEqual(run(['decrypt', '--entry', tf, '--key-file', hexKey]).status, 0);

  // decrypting a plaintext entry is an error
  const plain = appendToFile(dir, ks, 'plain.json');
  assert.notStrictEqual(run(['decrypt', '--entry', plain.file, '--key-file', hexKey]).status, 0);
});

test('keys of the wrong length are rejected and nothing is written', () => {
  const dir = tmp();
  const { ks } = keygen(dir);
  const cases = { short: randomBytes(16), long: randomBytes(33), badhex: Buffer.from('zz'.repeat(32)), shorthex: Buffer.from(randomBytes(16).toString('hex')) };
  for (const [name, content] of Object.entries(cases)) {
    const kf = path.join(dir, `${name}.key`);
    fs.writeFileSync(kf, content);
    const { r, file } = appendToFile(dir, ks, `${name}.json`, ['--encrypt-key-file', kf]);
    assert.notStrictEqual(r.status, 0, name);
    assert.match(r.stderr, /32/, name);
    assert.ok(!fs.existsSync(file), name);
  }
  // the key can never be passed on the command line
  const r = run(['append', '--keystore', ks, '--type', 't', '--data', '{}', '--ledger', LEDGER, '--encrypt-key', 'ab'.repeat(32)]);
  assert.notStrictEqual(r.status, 0);
  assert.ok(!r.stderr.includes('ab'.repeat(32)) || /unknown option/i.test(r.stderr));
});

// Builds blocks.jsonl directly with the Ledger (one JSON block per line), using CLI-signed entries.
function buildDataDir(dir, n = 3) {
  const { ks } = keygen(dir);
  const ledger = new Ledger();
  const ids = [];
  for (let b = 0; b < n; b++) {
    for (let i = 0; i < 2; i++) {
      const { r, file } = appendToFile(dir, ks, `b${b}e${i}.json`, [], JSON.stringify({ b, i }), ledger.id);
      assert.strictEqual(r.status, 0, r.stderr);
      const e = readJson(file);
      ledger.append(e);
      ids.push(e.id);
    }
    ledger.seal();
  }
  const dataDir = path.join(dir, 'data');
  fs.mkdirSync(dataDir);
  const lines = ledger.blocks.map((blk) => JSON.stringify(blk)).join('\n') + '\n';
  fs.writeFileSync(path.join(dataDir, 'blocks.jsonl'), lines);
  return { dataDir, ledger, ids, ks };
}

test('verify: good data dir exits 0, corrupted blocks.jsonl exits 2, checkpoint detects truncation', () => {
  const dir = tmp();
  const { dataDir, ledger } = buildDataDir(dir);
  const ok = run(['verify', '--data-dir', dataDir]);
  assert.strictEqual(ok.status, 0, ok.stderr);
  assert.strictEqual(ok.json.valid, true);
  assert.strictEqual(ok.json.blocks, 4);
  assert.deepStrictEqual(ok.json.errors, []);

  // checkpoint roundtrip
  const cpFile = path.join(dir, 'cp.json');
  const cp = run(['checkpoint', '--data-dir', dataDir, '--out', cpFile]);
  assert.strictEqual(cp.status, 0, cp.stderr);
  assert.deepStrictEqual(cp.json, { ...ledger.checkpoint(), ledger: ledger.id });
  assert.deepStrictEqual(readJson(cpFile), { ...ledger.checkpoint(), ledger: ledger.id });
  assert.strictEqual(run(['verify', '--data-dir', dataDir, '--checkpoint', cpFile]).status, 0);

  // truncation: plain verify passes, pinned checkpoint fails
  const file = path.join(dataDir, 'blocks.jsonl');
  const original = fs.readFileSync(file, 'utf8');
  fs.writeFileSync(file, original.split('\n').slice(0, 3).join('\n') + '\n');
  assert.strictEqual(run(['verify', '--data-dir', dataDir]).status, 0);
  const t = run(['verify', '--data-dir', dataDir, '--checkpoint', cpFile]);
  assert.strictEqual(t.status, 2);
  assert.strictEqual(t.json.errors[0].code, 'CHECKPOINT_TRUNCATED');

  // hand-corrupt a payload in block 2
  const lines = original.trim().split('\n');
  const blk = JSON.parse(lines[2]);
  blk.entries[0].payload.data.b = 'tampered';
  lines[2] = JSON.stringify(blk);
  fs.writeFileSync(file, lines.join('\n') + '\n');
  const bad = run(['verify', '--data-dir', dataDir]);
  assert.strictEqual(bad.status, 2);
  assert.strictEqual(bad.json.valid, false);
  assert.ok(bad.json.errors.length > 0);
  assert.ok(bad.json.errors.some((e) => e.code === 'ENTRY_SIGNATURE'));

  // unparsable line is also exit 2, missing dir is exit 1
  lines[1] = '{"index": 1, broken';
  fs.writeFileSync(file, lines.join('\n') + '\n');
  const garbage = run(['verify', '--data-dir', dataDir]);
  assert.strictEqual(garbage.status, 2);
  assert.strictEqual(garbage.json.errors[0].code, 'PARSE');
  assert.strictEqual(run(['verify', '--data-dir', path.join(dir, 'nope')]).status, 1);
});

test('checkpoint --data-dir refuses an invalid chain', () => {
  const dir = tmp();
  const { dataDir } = buildDataDir(dir, 2);
  const file = path.join(dataDir, 'blocks.jsonl');
  const lines = fs.readFileSync(file, 'utf8').trim().split('\n');
  const blk = JSON.parse(lines[1]);
  blk.entries[0].type = 'evil';
  lines[1] = JSON.stringify(blk);
  fs.writeFileSync(file, lines.join('\n') + '\n');
  const r = run(['checkpoint', '--data-dir', dataDir]);
  assert.notStrictEqual(r.status, 0);
  assert.strictEqual(r.stdout, '');
});

test('verify-proof: unanchored without a checkpoint, anchored with one, wrong checkpoint and tampering exit 2', () => {
  const dir = tmp();
  const { ledger, ids } = buildDataDir(dir);
  const proof = ledger.proof(ids[ids.length - 1]); // last sealed block == head
  const pf = path.join(dir, 'proof.json');
  fs.writeFileSync(pf, JSON.stringify(proof));
  const ok = run(['verify-proof', '--proof', pf]);
  assert.strictEqual(ok.status, 0, ok.stderr);
  assert.strictEqual(ok.json.valid, true);
  assert.strictEqual(ok.json.anchored, false);
  assert.match(ok.json.note, /not anchored|anchored: false/i);
  assert.match(ok.stderr, /NOT anchored/);

  const cpFile = path.join(dir, 'cp.json');
  fs.writeFileSync(cpFile, JSON.stringify({ ...ledger.checkpoint(), ledger: ledger.id }));
  const anchored = run(['verify-proof', '--proof', pf, '--checkpoint', cpFile]);
  assert.strictEqual(anchored.status, 0, anchored.stderr);
  assert.strictEqual(anchored.json.anchored, true);
  assert.strictEqual(anchored.json.valid, true);

  // wrong checkpoint hash
  fs.writeFileSync(cpFile, JSON.stringify({ ...ledger.checkpoint(), hash: 'a'.repeat(64) }));
  const mm = run(['verify-proof', '--proof', pf, '--checkpoint', cpFile]);
  assert.strictEqual(mm.status, 2);
  assert.strictEqual(mm.json.anchored, false);
  assert.ok(mm.json.errors.some((e) => e.code === 'CHECKPOINT_HASH'));

  // proof for an older block than the checkpoint pins: valid but NOT anchored, exit 2
  const early = path.join(dir, 'early.json');
  fs.writeFileSync(early, JSON.stringify(ledger.proof(ids[0])));
  fs.writeFileSync(cpFile, JSON.stringify(ledger.checkpoint()));
  const older = run(['verify-proof', '--proof', early, '--checkpoint', cpFile]);
  assert.strictEqual(older.status, 2);
  assert.strictEqual(older.json.valid, true);
  assert.strictEqual(older.json.anchored, false);
  assert.match(older.stderr, /NOT ANCHORED/);

  // tampered entry hash
  fs.writeFileSync(pf, JSON.stringify({ ...proof, entryHash: 'b'.repeat(64) }));
  const bad = run(['verify-proof', '--proof', pf]);
  assert.strictEqual(bad.status, 2);
  assert.strictEqual(bad.json.valid, false);
});

test('verify-proof: forged proof (fake merkleRoot + real blockHash) is rejected against a real checkpoint', () => {
  const dir = tmp();
  const { ledger, ids } = buildDataDir(dir);
  const real = ledger.proof(ids[ids.length - 1]);
  const forged = { ...real, merkleRoot: 'c'.repeat(64), entryHash: 'd'.repeat(64), proof: [] };
  const pf = path.join(dir, 'forged.json');
  const cpFile = path.join(dir, 'cp.json');
  fs.writeFileSync(pf, JSON.stringify(forged));
  fs.writeFileSync(cpFile, JSON.stringify(ledger.checkpoint()));
  const r = run(['verify-proof', '--proof', pf, '--checkpoint', cpFile]);
  assert.strictEqual(r.status, 2, r.stdout);
  assert.strictEqual(r.json.anchored, false);
  assert.strictEqual(r.json.valid, false);
  assert.ok(r.json.errors.some((e) => e.code === 'PROOF_INVALID'));
  // and a self-consistent forgery for a fake block is "valid" without a checkpoint but never anchored with one
  const none = run(['verify-proof', '--proof', pf]);
  assert.strictEqual(none.status, 2);
});

test('append requires a ledger id: no --ledger with --out is a clear error; bad id rejected; nothing written', () => {
  const dir = tmp();
  const { ks } = keygen(dir);
  const f = path.join(dir, 'e.json');
  const none = run(['append', '--keystore', ks, '--type', 't', '--data', '{}', '--out', f]);
  assert.notStrictEqual(none.status, 0);
  assert.match(none.stderr, /ledger/i);
  const bad = run(['append', '--keystore', ks, '--type', 't', '--data', '{}', '--ledger', 'XYZ', '--out', f]);
  assert.notStrictEqual(bad.status, 0);
  assert.match(bad.stderr, /64/);
  assert.ok(!fs.existsSync(f));
});

test('F4: a ciphertext moved into another entry (different id/actor/type/ledger) fails to decrypt via the CLI', () => {
  const dir = tmp();
  const { ks } = keygen(dir);
  const keyFile = path.join(dir, 'key.hex');
  fs.writeFileSync(keyFile, randomBytes(32).toString('hex'));
  const { r, file } = appendToFile(dir, ks, 'orig.json', ['--encrypt-key-file', keyFile, '--key-id', 'k1'], '{"secret":"s3"}');
  assert.strictEqual(r.status, 0, r.stderr);
  const orig = readJson(file);
  assert.deepStrictEqual(run(['decrypt', '--entry', file, '--key-file', keyFile]).json, { secret: 's3' });

  const author = loadKeystore(ks, PASS);
  const mallory = generateKeyPair();
  const variants = {
    id: [{ id: randomUUID() }, author.privateKey],
    type: [{ type: 'other.type' }, author.privateKey],
    ledger: [{ ledger: 'b'.repeat(64) }, author.privateKey],
    actor: [{ actor: mallory.publicKey }, mallory.privateKey],
  };
  for (const [name, [patch, signer]] of Object.entries(variants)) {
    // a signer (even the genuine author) re-signs a perfectly valid entry around the copied ciphertext
    const { sig, ...rest } = orig; // eslint-disable-line no-unused-vars
    const moved = signEntry({ ...rest, ...patch }, signer);
    assert.ok(verifyEntry(moved), name);
    const mf = path.join(dir, `moved-${name}.json`);
    fs.writeFileSync(mf, JSON.stringify(moved));
    const d = run(['decrypt', '--entry', mf, '--key-file', keyFile]);
    assert.notStrictEqual(d.status, 0, name);
    assert.strictEqual(d.stdout, '', name);
    assert.match(d.stderr, /decryption failed/, `${name}: signature is valid, AAD must not match`);
  }
});

test('decrypt refuses an entry with a missing or invalid signature', () => {
  const dir = tmp();
  const { ks } = keygen(dir);
  const keyFile = path.join(dir, 'key.hex');
  fs.writeFileSync(keyFile, randomBytes(32).toString('hex'));
  const { file } = appendToFile(dir, ks, 'e.json', ['--encrypt-key-file', keyFile]);
  const e = readJson(file);
  const { sig, ...nosig } = e; // eslint-disable-line no-unused-vars
  const f1 = path.join(dir, 'nosig.json');
  fs.writeFileSync(f1, JSON.stringify(nosig));
  const r1 = run(['decrypt', '--entry', f1, '--key-file', keyFile]);
  assert.notStrictEqual(r1.status, 0);
  assert.match(r1.stderr, /signature/);
  assert.strictEqual(r1.stdout, '');
  // a bare envelope (no entry around it) cannot be decrypted either
  const f2 = path.join(dir, 'bare.json');
  fs.writeFileSync(f2, JSON.stringify(e.payload));
  assert.notStrictEqual(run(['decrypt', '--entry', f2, '--key-file', keyFile]).status, 0);
});

test('F11: --out refuses to overwrite without --force, and never follows symlinks (even with --force)', { skip: process.platform === 'win32' }, () => {
  const dir = tmp();
  const { ks } = keygen(dir);
  const base = ['append', '--keystore', ks, '--type', 't', '--data', '{}', '--ledger', LEDGER];

  const f = path.join(dir, 'e.json');
  assert.strictEqual(run([...base, '--out', f]).status, 0);
  assert.strictEqual(fs.statSync(f).mode & 0o777, 0o644);
  const before = fs.readFileSync(f, 'utf8');
  const again = run([...base, '--out', f]);
  assert.notStrictEqual(again.status, 0);
  assert.match(again.stderr, /overwrite/);
  assert.strictEqual(fs.readFileSync(f, 'utf8'), before);
  assert.strictEqual(run([...base, '--out', f, '--force']).status, 0);
  assert.notStrictEqual(fs.readFileSync(f, 'utf8'), before);

  // symlink to a victim file: refused with and without --force, victim untouched
  const victim = path.join(dir, 'victim.txt');
  fs.writeFileSync(victim, 'precious');
  const link = path.join(dir, 'link.json');
  fs.symlinkSync(victim, link);
  for (const extra of [[], ['--force']]) {
    const r = run([...base, '--out', link, ...extra]);
    assert.notStrictEqual(r.status, 0, extra.join(' '));
    assert.match(r.stderr, /symlink|overwrite/, extra.join(' '));
    assert.strictEqual(fs.readFileSync(victim, 'utf8'), 'precious');
  }
  // dangling symlink is refused too
  const dangling = path.join(dir, 'dangling.json');
  fs.symlinkSync(path.join(dir, 'does-not-exist'), dangling);
  assert.notStrictEqual(run([...base, '--out', dangling]).status, 0);
  assert.ok(!fs.existsSync(path.join(dir, 'does-not-exist')));

  // keygen: symlink and overwrite refusal, keystore mode 0600
  const klink = path.join(dir, 'klink.keystore');
  fs.symlinkSync(victim, klink);
  for (const extra of [[], ['--force']]) {
    const k = run(['keygen', '--out', klink, ...extra]);
    assert.notStrictEqual(k.status, 0, extra.join(' '));
    assert.strictEqual(fs.readFileSync(victim, 'utf8'), 'precious');
  }
  const ksFile = path.join(dir, 'k2.keystore');
  assert.strictEqual(run(['keygen', '--out', ksFile]).status, 0);
  assert.strictEqual(fs.statSync(ksFile).mode & 0o777, 0o600);
  assert.notStrictEqual(run(['keygen', '--out', ksFile]).status, 0);
  assert.strictEqual(run(['keygen', '--out', ksFile, '--force']).status, 0);
  assert.strictEqual(fs.statSync(ksFile).mode & 0o777, 0o600);

  // checkpoint --out
  const sub = path.join(dir, 'sub');
  fs.mkdirSync(sub);
  const { dataDir } = buildDataDir(sub);
  const cpf = path.join(dir, 'cp.json');
  assert.strictEqual(run(['checkpoint', '--data-dir', dataDir, '--out', cpf]).status, 0);
  assert.notStrictEqual(run(['checkpoint', '--data-dir', dataDir, '--out', cpf]).status, 0);
  assert.strictEqual(run(['checkpoint', '--data-dir', dataDir, '--out', cpf, '--force']).status, 0);
});

test('serve: refuses to start without an allowlist unless --open-registration; validates --allow', () => {
  const dir = tmp();
  const d = path.join(dir, 'd');
  const base = ['serve', '--data-dir', d, '--port', '0'];
  const env = { KRUGER_ADMIN_TOKEN: TOKEN };
  const none = run(base, env);
  assert.notStrictEqual(none.status, 0);
  assert.match(none.stderr, /allowlist/);
  assert.match(none.stderr, /--open-registration/);
  assert.ok(!fs.existsSync(d));
  for (const bad of ['xyz', 'A'.repeat(64), 'ab'.repeat(31), '0'.repeat(64), `01${'0'.repeat(62)}`]) {
    const r = run([...base, '--allow', bad], env);
    assert.notStrictEqual(r.status, 0, bad);
    assert.match(r.stderr, /allow|actor/i, bad);
    assert.ok(!fs.existsSync(d), bad);
  }
  assert.ok(isAcceptableActor(generateKeyPair().publicKey));
  const envBad = run(base, { ...env, KRUGER_ALLOWED_ACTORS: `${generateKeyPair().publicKey},nothex` });
  assert.notStrictEqual(envBad.status, 0);
  for (const flag of [['--rate-ip', '0'], ['--max-body-bytes', 'x'], ['--skew-ms', '-1'], ['--max-store-bytes', '1.5'], ['--rate-global', 'abc'], ['--rate-actor', '']]) {
    const r = run([...base, '--allow', generateKeyPair().publicKey, ...flag], env);
    assert.notStrictEqual(r.status, 0, flag.join(' '));
    assert.match(r.stderr, new RegExp(flag[0].slice(2)), flag.join(' '));
  }
});

test('unknown flags, unknown commands, positionals and missing options are errors', () => {
  const dir = tmp();
  for (const args of [
    ['keygen', '--out', path.join(dir, 'k'), '--bogus'],
    ['verify', '--data-dir', dir, '--nope', '1'],
    ['seal', '--server', 'http://127.0.0.1:1', '--token', 'abc'],
    ['serve', '--password', 'x'],
    ['frobnicate'],
    ['verify', 'positional'],
    ['keygen'],
    ['append', '--type', 't'],
  ]) {
    const r = run(args);
    assert.notStrictEqual(r.status, 0, args.join(' '));
    assert.ok(r.stderr.length > 0, args.join(' '));
  }
  const bogus = run(['keygen', '--out', path.join(dir, 'k2'), '--bogus']);
  assert.match(bogus.stderr, /bogus/);
  assert.ok(!fs.existsSync(path.join(dir, 'k2')));
});

test('--help works for every command and exits 0', () => {
  const top = run(['--help']);
  assert.strictEqual(top.status, 0);
  for (const c of ['keygen', 'append', 'serve', 'seal', 'verify', 'proof', 'verify-proof', 'checkpoint', 'decrypt']) {
    assert.match(top.stdout, new RegExp(`\\b${c}\\b`));
    const h = run([c, '--help']);
    assert.strictEqual(h.status, 0, c);
    assert.match(h.stdout, /Usage:/, c);
  }
});

test('serve refuses to start without a (long enough) admin token', () => {
  const dir = tmp();
  const args = ['serve', '--data-dir', path.join(dir, 'd'), '--port', '0'];
  const none = run(args);
  assert.notStrictEqual(none.status, 0);
  assert.match(none.stderr, /KRUGER_ADMIN_TOKEN/);
  const short = run(args, { KRUGER_ADMIN_TOKEN: 'short' });
  assert.notStrictEqual(short.status, 0);
  assert.match(short.stderr, /too short/);
  assert.ok(!short.stderr.includes('short\n') || /KRUGER_ADMIN_TOKEN/.test(short.stderr));
  assert.ok(!fs.existsSync(path.join(dir, 'd')), 'must not create the data dir before the token check passes');
  const tokenOnCli = run([...args, '--admin-token', 'x'.repeat(32)]);
  assert.notStrictEqual(tokenOnCli.status, 0);
});

test('seal without KRUGER_ADMIN_TOKEN fails before any network call', () => {
  const r = run(['seal', '--server', 'http://127.0.0.1:1']);
  assert.notStrictEqual(r.status, 0);
  assert.match(r.stderr, /KRUGER_ADMIN_TOKEN/);
});

// ---------------------------------------------------------------- end to end (needs src/service.js)
const SERVICE_PRESENT = fs.existsSync(path.join(__dirname, '..', 'src', 'service.js'));

test('end to end: serve + append --server + seal + proof + verify-proof + verify', { skip: SERVICE_PRESENT ? false : 'src/service.js does not exist yet' }, async () => {
  const dir = tmp();
  const dataDir = path.join(dir, 'data');
  const { ks, actor } = keygen(dir);
  // allowlist via KRUGER_ALLOWED_ACTORS (the env alternative to --allow)
  const server = spawn(process.execPath, [BIN, 'serve', '--data-dir', dataDir, '--port', '0', '--rate-ip', '1000', '--rate-actor', '1000', '--rate-global', '5000'], {
    env: childEnv({ KRUGER_ADMIN_TOKEN: TOKEN, KRUGER_ALLOWED_ACTORS: actor }),
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  server.stderr.on('data', (d) => { stderr += d; });
  const exited = new Promise((resolve) => server.on('exit', (code, sig) => resolve({ code, sig })));
  try {
    const started = await new Promise((resolve, reject) => {
      let buf = '';
      const timer = setTimeout(() => reject(new Error(`server did not start: ${stderr}`)), 15000);
      server.stdout.on('data', (d) => {
        buf += d;
        const nl = buf.indexOf('\n');
        if (nl !== -1) { clearTimeout(timer); try { resolve(JSON.parse(buf.slice(0, nl))); } catch (e) { reject(e); } }
      });
      exited.then((x) => { clearTimeout(timer); reject(new Error(`server exited early (${x.code}): ${stderr}`)); });
    });
    assert.strictEqual(started.host, '127.0.0.1');
    assert.strictEqual(started.allowedActors, 1);
    assert.strictEqual(started.openRegistration, false);
    assert.ok(started.port > 0);
    const url = started.url;

    // ledger id comes from GET /checkpoint when --ledger is not given
    const ap = run(['append', '--keystore', ks, '--type', 'e2e', '--data', '{"k":"v"}', '--server', url]);
    assert.strictEqual(ap.status, 0, ap.stderr);
    assert.strictEqual(ap.json.actor, actor);
    assert.match(ap.json.ledger, /^[0-9a-f]{64}$/);

    // a non-allowlisted actor is refused with 403
    const other = keygen(dir, 'other.keystore');
    const denied = run(['append', '--keystore', other.ks, '--type', 'e2e', '--data', '{}', '--server', url]);
    assert.notStrictEqual(denied.status, 0);
    assert.match(denied.stderr, /403/);
    const id = ap.json.id;

    const seal = run(['seal', '--server', url], { KRUGER_ADMIN_TOKEN: TOKEN });
    assert.strictEqual(seal.status, 0, seal.stderr);
    assert.strictEqual(seal.json.sealed, true);
    assert.strictEqual(seal.json.entryCount, 1);
    const again = run(['seal', '--server', url], { KRUGER_ADMIN_TOKEN: TOKEN });
    assert.strictEqual(again.status, 0, again.stderr);
    assert.strictEqual(again.json.sealed, false);
    const badSeal = run(['seal', '--server', url], { KRUGER_ADMIN_TOKEN: 'wrong-token-wrong-token' });
    assert.notStrictEqual(badSeal.status, 0);
    assert.match(badSeal.stderr, /401/);
    assert.ok(!badSeal.stderr.includes('wrong-token'));

    const pf = path.join(dir, 'proof.json');
    const pr = run(['proof', '--server', url, '--id', id, '--out', pf]);
    assert.strictEqual(pr.status, 0, pr.stderr);
    assert.strictEqual(run(['verify-proof', '--proof', pf]).status, 0);

    const cpFile = path.join(dir, 'cp.json');
    const cp = run(['checkpoint', '--server', url, '--out', cpFile]);
    assert.strictEqual(cp.status, 0, cp.stderr);
    assert.strictEqual(cp.json.ledger, ap.json.ledger);
    const vp = run(['verify-proof', '--proof', pf, '--checkpoint', cpFile]);
    assert.strictEqual(vp.status, 0, vp.stderr + vp.stdout);
    assert.strictEqual(vp.json.anchored, true);

    // clean shutdown on SIGTERM exits 0
    server.kill('SIGTERM');
    const x = await exited;
    assert.strictEqual(x.code, 0, stderr);

    // offline verification of what the server stored, pinned to the checkpoint
    const v = run(['verify', '--data-dir', dataDir, '--checkpoint', cpFile]);
    assert.strictEqual(v.status, 0, v.stderr + v.stdout);
  } finally {
    if (server.exitCode === null) server.kill('SIGKILL');
  }
});

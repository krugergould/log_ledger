#!/usr/bin/env node
'use strict';
/*
 * clearstamp: command line interface for the clearstamp tamper-evident audit ledger.
 * Zero dependencies. All commands print machine-readable JSON to stdout on success and a
 * plain message to stderr (non-zero exit) on failure. Secrets (passphrases, admin token,
 * encryption keys) are never accepted on the command line and never printed.
 *
 * Exit codes: 0 ok | 1 error or bad usage | 2 verification failed (verify, verify-proof, verify-pack, verify-timestamp)
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { parseArgs } = require('node:util');
const { randomUUID } = require('node:crypto');
const { Ledger } = require('../src/ledger');
const kcrypto = require('../src/crypto');
const agent = require('../src/agent');
const timestamp = require('../src/timestamp');

const HEX64 = /^[0-9a-f]{64}$/;
const HTTP_TIMEOUT_MS = 15000;

class CliError extends Error {
  constructor(message, code = 1) {
    super(message);
    this.exitCode = code;
  }
}

// ---------------------------------------------------------------- helpers

function out(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

function warn(msg) {
  process.stderr.write(`clearstamp: warning: ${msg}\n`);
}

/**
 * Safe output file creation. Never follows a symlink (O_NOFOLLOW) and never silently overwrites: without `force` the file is
 * created with O_EXCL (fails if anything, including a dangling symlink, exists); with `force` an existing REGULAR file is
 * truncated, but a symlink is still refused. Mode 0600 for secret-bearing files, 0644 otherwise.
 */
function writeNewFile(file, data, { force = false, secret = false } = {}) {
  const C = fs.constants;
  const mode = secret ? 0o600 : 0o644;
  const flags = C.O_WRONLY | C.O_CREAT | (C.O_NOFOLLOW || 0) | (force ? 0 : C.O_EXCL);
  let fd;
  try {
    if (force) {
      const st = fs.lstatSync(file, { throwIfNoEntry: false });
      if (st && st.isSymbolicLink()) throw new CliError(`refusing to write through a symlink: ${file}`);
      if (st && !st.isFile()) throw new CliError(`refusing to overwrite ${file}: not a regular file`);
    }
    fd = fs.openSync(file, flags, mode);
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new CliError(`refusing to write ${file}: not a regular file`);
    if (force) {
      fs.ftruncateSync(fd, 0);
      fs.fchmodSync(fd, mode);
    }
    fs.writeSync(fd, data);
  } catch (e) {
    if (e instanceof CliError) throw e;
    if (e.code === 'EEXIST') throw new CliError(`refusing to overwrite existing file ${file} (use --force to replace a regular file)`);
    if (e.code === 'ELOOP') throw new CliError(`refusing to write through a symlink: ${file}`);
    throw new CliError(`cannot write ${file}: ${e.code || e.message}`);
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

function writeJsonFile(file, obj, opts) {
  writeNewFile(file, `${JSON.stringify(obj, null, 2)}\n`, opts);
}

function readJsonFile(file, label) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (e) {
    throw new CliError(`cannot read ${label} file ${file}: ${e.code || e.message}`);
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new CliError(`${label} file ${file} is not valid JSON`);
  }
}

function need(opts, name, cmd) {
  if (opts[name] === undefined) throw new CliError(`${cmd}: missing required option --${name} (see: clearstamp ${cmd} --help)`);
  return opts[name];
}

function parsePort(v) {
  if (!/^\d+$/.test(String(v))) throw new CliError('--port must be an integer between 0 and 65535');
  const n = Number(v);
  if (n > 65535) throw new CliError('--port must be an integer between 0 and 65535');
  return n;
}

/** Hidden (no-echo) prompt on a TTY using raw mode. */
function promptHidden(question) {
  return new Promise((resolve, reject) => {
    const stdin = process.stdin;
    let buf = '';
    const done = (fn, v) => {
      stdin.removeListener('data', onData);
      stdin.setRawMode(false);
      stdin.pause();
      process.stderr.write('\n');
      fn(v);
    };
    const onData = (chunk) => {
      for (const c of Array.from(chunk)) {
        if (c === '\r' || c === '\n' || c === '\u0004') return done(resolve, buf);
        if (c === '\u0003') return done(reject, new CliError('aborted', 130));
        if (c === '\u007f' || c === '\b') buf = Array.from(buf).slice(0, -1).join('');
        else buf += c;
      }
    };
    process.stderr.write(question);
    stdin.setRawMode(true);
    stdin.setEncoding('utf8');
    stdin.resume();
    stdin.on('data', onData);
  });
}

async function getPassphrase({ confirm = false } = {}) {
  const env = process.env.KRUGER_PASSPHRASE;
  if (env) return env;
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== 'function') {
    throw new CliError('no passphrase: set KRUGER_PASSPHRASE or run in an interactive terminal');
  }
  const p = await promptHidden('Keystore passphrase: ');
  if (!p) throw new CliError('passphrase must not be empty');
  if (confirm) {
    const p2 = await promptHidden('Repeat passphrase: ');
    if (p !== p2) throw new CliError('passphrases do not match');
  }
  return p;
}

/** Key file: 32 raw bytes, or 64 hex chars (surrounding whitespace allowed). Anything else is refused. */
function readKeyFile(file) {
  let buf;
  try {
    buf = fs.readFileSync(file);
  } catch (e) {
    throw new CliError(`cannot read key file ${file}: ${e.code || e.message}`);
  }
  // A 32-byte file made only of hex characters is almost certainly a mistaken 128-bit hex key, not a random raw key.
  if (buf.length === 32 && !/^[0-9a-fA-F]{32}$/.test(buf.toString('latin1'))) return Buffer.from(buf);
  const text = buf.toString('utf8').trim();
  if (/^[0-9a-fA-F]{64}$/.test(text)) return Buffer.from(text, 'hex');
  throw new CliError('key file must contain exactly 32 raw bytes or 64 hex characters (AES-256 needs a 32-byte key)');
}

function loadBlocks(dir) {
  const file = path.join(dir, 'blocks.jsonl');
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (e) {
    throw new CliError(`cannot read ${file}: ${e.code || e.message}`);
  }
  const blocks = [];
  const parseErrors = [];
  const lines = text.split('\n');
  while (lines.length && lines[lines.length - 1].trim() === '') lines.pop();
  lines.forEach((line, i) => {
    try {
      blocks.push(JSON.parse(line));
    } catch {
      parseErrors.push({ blockIndex: i, code: 'PARSE', message: `line ${i + 1} of blocks.jsonl is not valid JSON` });
    }
  });
  return { blocks, parseErrors };
}

function readCheckpointFile(file) {
  const cp = readJsonFile(file, 'checkpoint');
  return cp && typeof cp === 'object' && cp.checkpoint && typeof cp.checkpoint === 'object' ? cp.checkpoint : cp;
}

function normalizeServer(server) {
  let u;
  try {
    u = new URL(server);
  } catch {
    throw new CliError(`--server is not a valid URL: ${server}`);
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new CliError('--server must be an http:// or https:// URL');
  return { base: u.origin + u.pathname.replace(/\/+$/, ''), url: u };
}

async function http(server, method, p, { body, token } = {}) {
  const { base, url } = normalizeServer(server);
  if (token && url.protocol === 'http:' && !['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)) {
    warn('sending the admin token over plain http to a non-loopback host; use https');
  }
  const headers = { accept: 'application/json' };
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (token) headers.authorization = `Bearer ${token}`;
  let res;
  try {
    res = await fetch(base + p, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
    });
  } catch (e) {
    throw new CliError(`request to ${base}${p} failed: ${(e.cause && e.cause.code) || e.name || e.message}`);
  }
  const text = await res.text();
  let json;
  try { json = JSON.parse(text); } catch { json = undefined; }
  if (!res.ok) {
    const e = json && (json.error || json.message);
    const detail = e && typeof e === 'object' ? [e.code, e.message].filter(Boolean).join(': ') : e ? String(e) : text.slice(0, 300);
    throw new CliError(`server responded ${res.status}${detail ? `: ${detail}` : ''}`);
  }
  if (res.status === 204) return null;
  if (json === undefined) throw new CliError('server returned a non-JSON response');
  return json;
}

function adminToken() {
  const t = process.env.KRUGER_ADMIN_TOKEN;
  if (!t) throw new CliError('KRUGER_ADMIN_TOKEN is not set (the admin token is read only from the environment)');
  return t;
}

function unwrapProof(p) {
  if (p && typeof p === 'object' && !Array.isArray(p.proof) && p.proof && typeof p.proof === 'object' && p.proof.merkleRoot) return p.proof;
  return p;
}

// ---------------------------------------------------------------- commands

async function cmdKeygen(o) {
  const file = need(o, 'out', 'keygen');
  if (fs.lstatSync(file, { throwIfNoEntry: false }) && !o.force) throw new CliError(`refusing to overwrite existing file ${file} (use --force to replace a regular file)`);
  const passphrase = await getPassphrase({ confirm: true });
  if (passphrase.length < 8) throw new CliError('passphrase must be at least 8 characters');
  const kp = kcrypto.generateKeyPair();
  // saveKeystore writes with a plain writeFileSync (follows symlinks), so build the keystore in a private temp dir and then
  // create the real file with writeNewFile (O_NOFOLLOW, O_EXCL unless --force, mode 0600).
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clearstamp-ks-'));
  try {
    const tmpFile = path.join(tmpDir, 'ks');
    kcrypto.saveKeystore(tmpFile, kp.privateKey, passphrase);
    writeNewFile(file, fs.readFileSync(tmpFile), { force: !!o.force, secret: true });
  } catch (e) {
    if (e instanceof CliError) throw e;
    throw new CliError(`cannot write keystore: ${e.code || e.message}`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
  out({ actor: kp.publicKey });
}

async function cmdAppend(o) {
  const keystore = need(o, 'keystore', 'append');
  const type = need(o, 'type', 'append');
  const rawData = need(o, 'data', 'append');
  if (type.length === 0) throw new CliError('--type must be a non-empty string');
  if (o.out !== undefined && o.server !== undefined) throw new CliError('use either --out or --server, not both');
  if (o['key-id'] !== undefined && o['encrypt-key-file'] === undefined) throw new CliError('--key-id requires --encrypt-key-file');
  if (o.ledger !== undefined && !HEX64.test(o.ledger)) throw new CliError('--ledger must be a 64-character lowercase hex ledger id');
  if (o.ledger === undefined && o.server === undefined) {
    throw new CliError('append: the ledger id is required: pass --ledger <64-hex id> (the genesis block hash; get it from `clearstamp checkpoint --server <url>`) or use --server to fetch it');
  }

  let data;
  try {
    data = JSON.parse(rawData.startsWith('@') ? fs.readFileSync(rawData.slice(1), 'utf8') : rawData);
  } catch {
    throw new CliError('--data is not valid JSON (or the @file could not be read)');
  }
  // Validate key before asking for the passphrase.
  const key = o['encrypt-key-file'] !== undefined ? readKeyFile(o['encrypt-key-file']) : null;

  // Ledger id: pinned via --ledger, otherwise fetched from the server we are about to submit to. A signature is only valid on
  // this one ledger, so an id obtained from an untrusted server defeats the point: pin it with --ledger when that matters.
  let ledgerId = o.ledger;
  if (ledgerId === undefined) {
    const cp = readServerCheckpoint(await http(o.server, 'GET', '/checkpoint'));
    ledgerId = cp && cp.ledger;
    if (typeof ledgerId !== 'string' || !HEX64.test(ledgerId)) throw new CliError('server /checkpoint did not return a valid `ledger` id; pass --ledger explicitly');
  }

  const passphrase = await getPassphrase();
  let kp;
  try {
    kp = kcrypto.loadKeystore(keystore, passphrase);
  } catch (e) {
    throw new CliError(e.message);
  }
  // Encrypt first (AAD binds ciphertext to ledger, id, actor, type and keyId), then sign.
  let unsigned = { id: randomUUID(), ledger: ledgerId, actor: kp.publicKey, ts: new Date().toISOString(), type, payload: { enc: false, data } };
  if (key) {
    unsigned = kcrypto.encryptEntryPayload(unsigned, key, o['key-id']);
    key.fill(0);
  }
  const payload = unsigned.payload;
  const entry = kcrypto.signEntry(unsigned, kp.privateKey);
  const summary = { id: entry.id, ledger: entry.ledger, actor: entry.actor, entryHash: kcrypto.entryHash(entry), encrypted: payload.enc === true };

  if (o.server !== undefined) {
    const res = await http(o.server, 'POST', '/entries', { body: entry });
    out({ ...summary, server: res });
  } else if (o.out !== undefined) {
    writeJsonFile(o.out, entry, { force: !!o.force });
    out({ ...summary, out: o.out });
  } else {
    out({ ...summary, entry });
  }
}

async function cmdServe(o) {
  const token = process.env.KRUGER_ADMIN_TOKEN;
  if (!token) throw new CliError('KRUGER_ADMIN_TOKEN is not set: the admin token is read only from the environment');
  if (token.length < 16) throw new CliError('KRUGER_ADMIN_TOKEN is too short (minimum 16 characters)');
  const dataDir = need(o, 'data-dir', 'serve');
  const port = parsePort(need(o, 'port', 'serve'));
  const host = o.host || '127.0.0.1';
  const envAllowed = (process.env.KRUGER_ALLOWED_ACTORS || '').split(',').map((x) => x.trim()).filter(Boolean);
  const allowed = [...new Set([...(o.allow || []), ...envAllowed])];
  for (const a of allowed) {
    if (!HEX64.test(a)) throw new CliError(`allowed actors must be 64-character lowercase hex ids (--allow / KRUGER_ALLOWED_ACTORS), got: ${a.slice(0, 80)}`);
    if (!kcrypto.isAcceptableActor(a)) throw new CliError(`allowed actor is not an acceptable Ed25519 public key (small-order or non-canonical): ${a}`);
  }
  if (allowed.length === 0 && !o['open-registration']) {
    throw new CliError('serve: refusing to start without an allowlist. Pass at least one --allow <actorHex> (or set KRUGER_ALLOWED_ACTORS to a comma-separated list), or pass --open-registration to let ANY key append');
  }
  if (allowed.length === 0) warn('--open-registration: ANY holder of a fresh key can append entries and fill the disk, and can flood the anomaly detector with new actor ids. Use only on a trusted network.');
  const posInt = (name, { min = 1 } = {}) => {
    const v = o[name];
    if (v === undefined) return undefined;
    if (!/^\d{1,15}$/.test(v) || Number(v) < min) throw new CliError(`--${name} must be an integer >= ${min}`);
    return Number(v);
  };
  const maxBodyBytes = posInt('max-body-bytes');
  const rateIp = posInt('rate-ip');
  const rateActor = posInt('rate-actor');
  const rateGlobal = posInt('rate-global');
  const skewMs = posInt('skew-ms', { min: 0 });
  const maxStoreBytes = posInt('max-store-bytes');
  const trustProxy = o['trust-proxy'] === true;
  let autoSealMs;
  if (o['auto-seal-ms'] !== undefined) {
    if (!/^\d+$/.test(o['auto-seal-ms']) || Number(o['auto-seal-ms']) < 1) throw new CliError('--auto-seal-ms must be a positive integer');
    autoSealMs = Number(o['auto-seal-ms']);
  }
  const pinnedCheckpoint = o.pin !== undefined ? readCheckpointFile(o.pin) : undefined;

  let service;
  try {
    service = require('../src/service');
  } catch (e) {
    if (e && e.code === 'MODULE_NOT_FOUND' && /service/.test(e.message)) throw new CliError('this install has no src/service.js; cannot serve');
    throw e;
  }
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const rateLimit = {};
  if (rateIp !== undefined) rateLimit.perIp = rateIp;
  if (rateActor !== undefined) rateLimit.perActor = rateActor;
  if (rateGlobal !== undefined) rateLimit.global = rateGlobal;
  const config = {
    adminToken: token,
    allowedActors: allowed.length ? allowed : undefined,
    autoSealMs,
    pinnedCheckpoint,
    trustProxy: trustProxy || undefined,
    maxBodyBytes,
    skewMs,
    maxStoreBytes,
    rateLimit: Object.keys(rateLimit).length ? rateLimit : undefined,
  };
  for (const k of Object.keys(config)) if (config[k] === undefined) delete config[k];

  let svc;
  try {
    svc = await service.openService({ dataDir, config });
  } catch (e) {
    throw new CliError(`failed to open service (refusing to start): ${e.message}`);
  }
  await new Promise((resolve, reject) => {
    svc.server.once('error', reject);
    svc.server.listen(port, host, resolve);
  }).catch((e) => {
    throw new CliError(`cannot listen on ${host}:${port}: ${e.code || e.message}`);
  });
  const addr = svc.server.address();
  const urlHost = host.includes(':') ? `[${host}]` : host;
  out({
    event: 'listening',
    host,
    port: addr.port,
    url: `http://${urlHost}:${addr.port}`,
    dataDir,
    allowedActors: allowed.length,
    openRegistration: allowed.length === 0,
    trustProxy,
    autoSealMs: autoSealMs || null,
    pinned: !!pinnedCheckpoint,
  });

  let closing = false;
  const shutdown = async () => {
    if (closing) return;
    closing = true;
    const t = setTimeout(() => process.exit(1), 10000);
    t.unref();
    try {
      await svc.close();
    } catch (e) {
      process.stderr.write(`clearstamp: error during shutdown: ${e.message}\n`);
      process.exit(1);
    }
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  await new Promise(() => {}); // run until signalled
}

async function cmdSeal(o) {
  const res = await http(need(o, 'server', 'seal'), 'POST', '/seal', { body: {}, token: adminToken() });
  out(res === null ? { sealed: false, reason: 'no pending entries' } : { sealed: true, ...res });
}

function cmdVerify(o) {
  const dir = need(o, 'data-dir', 'verify');
  const { blocks, parseErrors } = loadBlocks(dir);
  let result;
  if (parseErrors.length) {
    result = { valid: false, errors: parseErrors };
  } else if (o.checkpoint !== undefined) {
    const cp = readCheckpointFile(o.checkpoint);
    result = Ledger.verifyAgainstCheckpoint(blocks, cp);
    if (cp && cp.ledger !== undefined && blocks.length && blocks[0] && cp.ledger !== blocks[0].hash) {
      result = { valid: false, errors: [...result.errors, { blockIndex: 0, code: 'CHECKPOINT_LEDGER', message: 'checkpoint belongs to a different ledger (ledger id differs from this chain\'s genesis hash)' }] };
    }
  } else {
    result = Ledger.validate(blocks);
  }
  const head = blocks.length ? blocks[blocks.length - 1] : null;
  out({
    valid: result.valid,
    blocks: blocks.length,
    head: head && !parseErrors.length ? { index: head.index, hash: head.hash, ts: head.ts } : null,
    checkpointChecked: o.checkpoint !== undefined,
    errors: result.errors,
  });
  if (!result.valid) {
    process.stderr.write(`clearstamp: chain INVALID (${result.errors.length} error(s))\n`);
    process.exitCode = 2;
  }
}

async function cmdProof(o) {
  const id = need(o, 'id', 'proof');
  const p = await http(need(o, 'server', 'proof'), 'GET', `/entries/${encodeURIComponent(id)}/proof`);
  if (o.out !== undefined) {
    writeJsonFile(o.out, p, { force: !!o.force });
    out({ ok: true, out: o.out, blockIndex: p.header && p.header.index, blockHash: p.blockHash });
  } else {
    out(p);
  }
}

function cmdVerifyProof(o) {
  const p = unwrapProof(readJsonFile(need(o, 'proof', 'verify-proof'), 'proof'));
  const blockIndex = p && p.header && typeof p.header === 'object' ? p.header.index : undefined;
  let result;
  if (o.checkpoint !== undefined) {
    const r = Ledger.verifyProofAgainstCheckpoint(p, readCheckpointFile(o.checkpoint));
    result = { valid: r.valid, anchored: r.anchored, blockIndex, blockHash: p && p.blockHash, errors: r.errors };
    if (r.valid && !r.anchored) {
      result.note = 'proof is internally consistent but NOT anchored: the pinned checkpoint is not this proof\'s block. Use a checkpoint of this exact block, or pin a later checkpoint and run `clearstamp verify --checkpoint` on the chain.';
    }
  } else {
    const valid = Ledger.verifyProof(p);
    result = {
      valid,
      anchored: false,
      blockIndex,
      blockHash: p && p.blockHash,
      errors: valid ? [] : [{ code: 'PROOF_INVALID', message: 'proof is malformed or not internally consistent' }],
      note: 'anchored: false. Without --checkpoint this only shows the entry is committed to the proof\'s own block header; a forger can fabricate a self-consistent proof. Pin a checkpoint to anchor it.',
    };
  }
  out(result);
  if (o.checkpoint !== undefined) {
    if (!(result.valid && result.anchored)) {
      process.stderr.write(`clearstamp: proof NOT ANCHORED (${result.valid ? 'internally consistent but not tied to the pinned checkpoint' : 'invalid'}: ${result.errors.map((e) => e.code).join(', ')})\n`);
      process.exitCode = 2;
    }
  } else if (!result.valid) {
    process.stderr.write(`clearstamp: proof INVALID (${result.errors.map((e) => e.code).join(', ')})\n`);
    process.exitCode = 2;
  } else {
    process.stderr.write('clearstamp: proof is internally consistent but NOT anchored (no --checkpoint given)\n');
  }
}

async function cmdCheckpoint(o) {
  if ((o.server === undefined) === (o['data-dir'] === undefined)) throw new CliError('checkpoint: give exactly one of --server or --data-dir');
  let cp;
  if (o.server !== undefined) {
    cp = readServerCheckpoint(await http(o.server, 'GET', '/checkpoint'));
  } else {
    const { blocks, parseErrors } = loadBlocks(o['data-dir']);
    const r = parseErrors.length ? { valid: false, errors: parseErrors } : Ledger.validate(blocks);
    if (!r.valid) throw new CliError(`refusing to checkpoint an invalid chain (${r.errors.length} error(s)); run: clearstamp verify --data-dir ${o['data-dir']}`);
    const h = blocks[blocks.length - 1];
    cp = { index: h.index, hash: h.hash, ts: h.ts, ledger: blocks[0].hash };
  }
  if (o.out !== undefined) writeJsonFile(o.out, cp, { force: !!o.force });
  out(cp);
}

function readServerCheckpoint(res) {
  return res && res.checkpoint && typeof res.checkpoint === 'object' ? res.checkpoint : res;
}

function cmdDecrypt(o) {
  const entry = readJsonFile(need(o, 'entry', 'decrypt'), 'entry');
  const key = readKeyFile(need(o, 'key-file', 'decrypt'));
  try {
    if (!entry || typeof entry !== 'object' || !entry.payload || entry.payload.enc !== true) throw new CliError('entry payload is not encrypted (a full signed entry is required)');
    // The signature is mandatory: it covers ledger, id, actor, type and the ciphertext, so a missing or bad one means the
    // entry (or the ciphertext inside it) may have been substituted. The AAD check below then binds ciphertext to that entry.
    if (!kcrypto.verifyEntry(entry)) throw new CliError('entry signature is missing or invalid; refusing to decrypt');
    let plain;
    try {
      plain = kcrypto.decryptEntryPayload(entry, key);
    } catch (e) {
      throw new CliError(e.message);
    }
    out(plain);
  } finally {
    key.fill(0);
  }
}

function cmdAgentPack(o) {
  const dir = need(o, 'data-dir', 'agent-pack');
  const outFile = need(o, 'out', 'agent-pack');
  const { blocks, parseErrors } = loadBlocks(dir);
  if (parseErrors.length) throw new CliError(`refusing to build a pack: ${parseErrors[0].message}`);
  const checkpoint = o.checkpoint !== undefined ? readCheckpointFile(o.checkpoint) : undefined;
  let pack;
  try {
    pack = agent.buildEvidencePack({ blocks, checkpoint, from: o.from, to: o.to, session: o.session, agentId: o.agent, complete: !!o.complete });
  } catch (e) {
    throw new CliError(e.message);
  }
  writeJsonFile(outFile, pack, { force: !!o.force });
  if (o.report !== undefined) writeNewFile(o.report, agent.renderPackReport(pack, agent.verifyEvidencePack(pack)), { force: !!o.force });
  out({ ok: true, out: outFile, report: o.report, checkpoint: pack.checkpoint, ledger: pack.ledger, complete: pack.complete, skipped: pack.skipped.length, summary: pack.summary });
}

function cmdVerifyPack(o) {
  const pack = readJsonFile(need(o, 'pack', 'verify-pack'), 'pack');
  const pinned = o.checkpoint !== undefined ? readCheckpointFile(o.checkpoint) : undefined;
  const r = agent.verifyEvidencePack(pack, pinned);
  const result = { valid: r.valid, anchored: r.anchored, complete: r.complete, errors: r.errors, warnings: r.warnings, summary: r.summary };
  if (!pinned) result.note = 'anchored: false. Without --checkpoint this only shows the pack is self-consistent; anyone can build one. Compare it with a checkpoint you obtained independently.';
  if (o.report !== undefined) writeNewFile(o.report, agent.renderPackReport(pack, r), { force: !!o.force });
  out(result);
  if (!r.valid || (pinned && !r.anchored)) {
    process.stderr.write(`clearstamp: evidence pack ${r.valid ? 'NOT ANCHORED' : 'INVALID'} (${r.errors.map((e) => e.code).join(', ')})\n`);
    process.exitCode = 2;
  } else if (o.strict && (r.warnings.length || !r.complete)) {
    process.stderr.write(`clearstamp: --strict: ${r.complete ? '' : 'pack is not complete; '}${r.warnings.map((w) => w.code).join(', ')}\n`);
    process.exitCode = 2;
  } else if (!pinned) {
    process.stderr.write('clearstamp: evidence pack is self-consistent but NOT anchored (no --checkpoint given)\n');
  }
}

function checkpointDigestOrFail(file) {
  const cp = readCheckpointFile(file);
  try {
    return { cp, digest: timestamp.checkpointDigest(cp) };
  } catch (e) {
    throw new CliError(`checkpoint file ${file}: ${e.message}`);
  }
}

async function cmdTimestamp(o) {
  const { cp, digest } = checkpointDigestOrFail(need(o, 'checkpoint', 'timestamp'));
  const outFile = need(o, 'out', 'timestamp');
  // check before contacting the TSA, so a refused overwrite does not waste a request
  if (fs.lstatSync(outFile, { throwIfNoEntry: false }) && !o.force) throw new CliError(`refusing to overwrite existing file ${outFile} (use --force to replace a regular file)`);
  const url = o.tsa === undefined ? timestamp.DEFAULT_TSA_URL : o.tsa;
  let r;
  try {
    r = await timestamp.requestTimestamp(digest, { url, timeoutMs: HTTP_TIMEOUT_MS });
  } catch (e) {
    throw new CliError(`timestamp: ${e.message}`);
  }
  // The reply already matches the digest and nonce; also check its signature before saving it (the chain is checked by
  // verify-timestamp, which needs the TSA's CA certificate).
  const v = timestamp.verifyTimestamp(r.response, digest, { nonce: r.nonce });
  if (!v.valid) throw new CliError(`timestamp: the TSA reply does not verify, not saved (${v.errors.map((e) => e.code).join(', ')})`, 2);
  writeNewFile(outFile, r.response, { force: !!o.force });
  out({
    ok: true, out: outFile, digest: r.digest, genTime: r.genTime, serialNumber: r.serialNumber, policy: r.policy, tsa: r.tsa, tsaUrl: r.url,
    checkpoint: { ledger: cp.ledger, index: cp.index, hash: cp.hash },
  });
  process.stderr.write('clearstamp: timestamp saved. Check it, including the TSA certificate chain, with `clearstamp verify-timestamp --ca <tsa-ca.pem>`\n');
}

function cmdVerifyTimestamp(o) {
  const { digest } = checkpointDigestOrFail(need(o, 'checkpoint', 'verify-timestamp'));
  const tsrFile = need(o, 'tsr', 'verify-timestamp');
  let der;
  try {
    der = fs.readFileSync(tsrFile);
  } catch (e) {
    throw new CliError(`cannot read timestamp file ${tsrFile}: ${e.code || e.message}`);
  }
  let trustedCerts;
  if (o.ca !== undefined) {
    trustedCerts = o.ca.map((f) => {
      try {
        return fs.readFileSync(f);
      } catch (e) {
        throw new CliError(`cannot read CA file ${f}: ${e.code || e.message}`);
      }
    });
  }
  const r = timestamp.verifyTimestamp(der, digest, { trustedCerts });
  const badCa = r.errors.find((e) => e.code === 'TS_BAD_TRUST_ANCHOR');
  if (badCa) throw new CliError(`--ca: ${badCa.message}`);
  const result = {
    valid: r.valid, chainTrusted: r.chainTrusted, genTime: r.genTime, serialNumber: r.serialNumber, policy: r.policy, tsa: r.tsa,
    digest: digest.toString('hex'), errors: r.errors, warnings: r.warnings,
  };
  if (r.valid && !r.chainTrusted) result.note = 'chainTrusted: false. The signature matches the certificate in the token, but nothing shows that certificate belongs to a TSA you trust. Pass the TSA CA certificate with --ca.';
  out(result);
  if (!r.valid) {
    process.stderr.write(`clearstamp: timestamp INVALID (${r.errors.map((e) => e.code).join(', ')})\n`);
    process.exitCode = 2;
  } else if (!r.chainTrusted) {
    if (o['allow-untrusted-chain']) {
      process.stderr.write('clearstamp: timestamp signature is valid but the TSA certificate chain was NOT checked (no --ca given)\n');
    } else {
      // A token signed by any self-made certificate would pass the checks above, so an unchecked chain is not a pass.
      process.stderr.write('clearstamp: the TSA certificate chain was NOT checked. Pass the TSA CA certificate with --ca, or --allow-untrusted-chain to accept the signature alone\n');
      process.exitCode = 2;
    }
  }
}

// ---------------------------------------------------------------- command table / help

const COMMANDS = {
  keygen: {
    summary: 'create an encrypted Ed25519 keystore and print the actor id (public key hex)',
    usage: 'clearstamp keygen --out <keystore> [--force]',
    options: { out: { type: 'string' }, force: { type: 'boolean' } },
    help: [
      '  --out <path>   where to write the keystore (must not exist; created with mode 0600, never through a symlink)',
      '  --force        replace an existing regular file (a symlink is still refused)',
      '',
      'Passphrase: KRUGER_PASSPHRASE env var, or a no-echo prompt on a TTY. Minimum 8 characters.',
      'Prints {"actor": "<public key hex>"}. The private key never leaves the keystore.',
    ],
    run: cmdKeygen,
  },
  append: {
    summary: 'build and sign an entry; write it to a file or POST it to a server',
    usage: 'clearstamp append --keystore <path> --type <string> --data <json|@file> [--encrypt-key-file <path>] [--key-id <id>] [--ledger <id>] [--out <file> | --server <url>] [--force]',
    options: {
      keystore: { type: 'string' }, type: { type: 'string' }, data: { type: 'string' },
      'encrypt-key-file': { type: 'string' }, 'key-id': { type: 'string' }, out: { type: 'string' }, server: { type: 'string' },
      ledger: { type: 'string' }, force: { type: 'boolean' },
    },
    help: [
      '  --keystore <path>          keystore made by `clearstamp keygen` (passphrase from KRUGER_PASSPHRASE or prompt)',
      '  --type <string>            entry type, e.g. "login" (non-empty)',
      '  --data <json|@file>        payload data: inline JSON, or @path to read JSON from a file',
      '  --encrypt-key-file <path>  encrypt the payload with AES-256-GCM; file holds 32 raw bytes or 64 hex chars',
      '  --key-id <id>              label stored in the envelope to say which key was used (not secret)',
      '  --ledger <id>              64-hex ledger id (genesis block hash). Signed into the entry so it is valid on one ledger only.',
      '                             Required with --out or stdout; with --server it defaults to GET <url>/checkpoint .ledger',
      '                             (pin it explicitly if you do not trust the server to tell you which ledger you are writing to)',
      '  --out <file>               write the signed entry JSON here (refuses to overwrite or follow a symlink)',
      '  --server <url>             POST the signed entry to <url>/entries',
      '  --force                    allow --out to replace an existing regular file',
      '',
      'The ciphertext is bound (AES-GCM AAD) to { ledger, id, actor, type, keyId }, so it cannot be moved to another entry.',
      'With neither --out nor --server, the signed entry is included in the JSON on stdout.',
      'Encryption keys are only ever read from a file, never from the command line.',
    ],
    run: cmdAppend,
  },
  serve: {
    summary: 'run the HTTP ledger server',
    usage: 'clearstamp serve --data-dir <dir> --port <n> [--host 127.0.0.1] [--allow <actorHex>]... [--auto-seal-ms <n>] [--pin <checkpoint.json>]\n         [--open-registration] [--trust-proxy] [--max-body-bytes <n>] [--rate-ip <n>] [--rate-actor <n>] [--rate-global <n>]\n         [--skew-ms <n>] [--max-store-bytes <n>]',
    options: {
      'data-dir': { type: 'string' }, port: { type: 'string' }, host: { type: 'string' },
      allow: { type: 'string', multiple: true }, 'auto-seal-ms': { type: 'string' }, pin: { type: 'string' },
      'open-registration': { type: 'boolean' }, 'trust-proxy': { type: 'boolean' }, 'max-body-bytes': { type: 'string' },
      'rate-ip': { type: 'string' }, 'rate-actor': { type: 'string' }, 'rate-global': { type: 'string' },
      'skew-ms': { type: 'string' }, 'max-store-bytes': { type: 'string' },
    },
    help: [
      '  --data-dir <dir>      storage directory (created with mode 0700 if missing)',
      '  --port <n>            TCP port (0 picks a free port; the startup line reports it)',
      '  --host <addr>         bind address (default 127.0.0.1; use 0.0.0.0 only behind TLS/a trusted network)',
      '  --allow <actorHex>    only accept entries from this actor (64 lowercase hex); repeat for several. Also read from',
      '                        KRUGER_ALLOWED_ACTORS (comma-separated). At least one is REQUIRED unless --open-registration.',
      '  --open-registration   accept entries from ANY key (warns: anyone can append and fill the disk)',
      '  --trust-proxy         take the client IP from X-Forwarded-For (only behind a proxy that overwrites it; otherwise clients can spoof it)',
      '  --max-body-bytes <n>  request body cap in bytes',
      '  --rate-ip <n> --rate-actor <n> --rate-global <n>   requests per rate window per IP / per actor / for the whole server',
      '  --skew-ms <n>         allowed clock skew for entry timestamps (milliseconds)',
      '  --max-store-bytes <n> refuse writes (507) once the data directory would exceed this size',
      '  --auto-seal-ms <n>    seal pending entries into a block every n milliseconds',
      '  --pin <file>          pinned checkpoint JSON; the server refuses to start if the stored chain does not contain it',
      '',
      'The admin token is read ONLY from the KRUGER_ADMIN_TOKEN environment variable (min 16 chars).',
      'Prints one startup JSON line, handles SIGINT/SIGTERM by closing cleanly and exiting 0.',
    ],
    run: cmdServe,
  },
  seal: {
    summary: 'ask a server to seal pending entries into a block (admin)',
    usage: 'clearstamp seal --server <url>',
    options: { server: { type: 'string' } },
    help: ['  --server <url>   server base URL', '', 'Admin token from the KRUGER_ADMIN_TOKEN environment variable.'],
    run: cmdSeal,
  },
  verify: {
    summary: 'offline: validate the chain in a data directory (exit 0 valid, 2 invalid)',
    usage: 'clearstamp verify --data-dir <dir> [--checkpoint <file>]',
    options: { 'data-dir': { type: 'string' }, checkpoint: { type: 'string' } },
    help: [
      '  --data-dir <dir>      directory containing blocks.jsonl',
      '  --checkpoint <file>   also require the chain to contain this pinned checkpoint (detects truncation and rewrites)',
      '',
      'Prints {valid, blocks, head, errors}. Exit code 0 = valid, 2 = invalid, 1 = could not run.',
    ],
    run: cmdVerify,
  },
  proof: {
    summary: 'fetch an inclusion proof for a sealed entry',
    usage: 'clearstamp proof --server <url> --id <entry id> [--out <file>] [--force]',
    options: { server: { type: 'string' }, id: { type: 'string' }, out: { type: 'string' }, force: { type: 'boolean' } },
    help: ['  --server <url>   server base URL', '  --id <entry id>  id printed by `clearstamp append`', '  --out <file>     save the proof here (refuses to overwrite)', '  --force          allow --out to replace an existing regular file'],
    run: cmdProof,
  },
  'verify-proof': {
    summary: 'offline: verify an inclusion proof, optionally against a pinned checkpoint',
    usage: 'clearstamp verify-proof --proof <file> [--checkpoint <file>]',
    options: { proof: { type: 'string' }, checkpoint: { type: 'string' } },
    help: [
      '  --proof <file>        proof JSON from `clearstamp proof`',
      '  --checkpoint <file>   checkpoint JSON; the proof must be for exactly that block (same index and hash)',
      '',
      'With --checkpoint: exit 0 only if the proof is valid AND anchored to that block; exit 2 otherwise (the output says which).',
      'Without --checkpoint the proof is only checked for internal consistency (entry committed to its own block header).',
      'It prints "anchored": false because anyone can build a self-consistent proof. To cover an older block, pin a recent',
      'checkpoint and run `clearstamp verify --data-dir <dir> --checkpoint <file>` on the chain.',
    ],
    run: cmdVerifyProof,
  },
  checkpoint: {
    summary: 'print (and optionally save) the current head checkpoint',
    usage: 'clearstamp checkpoint (--server <url> | --data-dir <dir>) [--out <file>] [--force]',
    options: { server: { type: 'string' }, 'data-dir': { type: 'string' }, out: { type: 'string' }, force: { type: 'boolean' } },
    help: ['  --server <url>    read from a running server', '  --data-dir <dir>  compute offline from blocks.jsonl (chain must validate)', '  --out <file>      also save as JSON (refuses to overwrite)', '  --force           allow --out to replace an existing regular file', '', 'Prints {index, hash, ts, ledger}; `ledger` is the ledger id (genesis block hash) that `append --ledger` needs.'],
    run: cmdCheckpoint,
  },
  'agent-pack': {
    summary: 'offline: export an evidence pack of AI agent actions (entries, proofs, header chain, control mapping)',
    usage: 'clearstamp agent-pack --data-dir <dir> --out <file> [--checkpoint <file>] [--from <iso>] [--to <iso>] [--session <id>] [--agent <id>] [--complete] [--report <file.md>] [--force]',
    options: {
      'data-dir': { type: 'string' }, out: { type: 'string' }, checkpoint: { type: 'string' }, from: { type: 'string' }, to: { type: 'string' },
      session: { type: 'string' }, agent: { type: 'string' }, complete: { type: 'boolean' }, report: { type: 'string' }, force: { type: 'boolean' },
    },
    help: [
      '  --data-dir <dir>     directory containing blocks.jsonl (the chain must validate)',
      '  --out <file>         where to write the pack JSON (refuses to overwrite)',
      '  --checkpoint <file>  anchor the pack to this checkpoint (default: the current head). Publish it somewhere independent.',
      '  --from / --to <iso>  only events with ts in this range',
      '  --session <id>       only one agent session;  --agent <id>  only one agent',
      '  --complete           also include every entry of every block (non-agent ones too) so the verifier can confirm',
      '                       no matching agent event was left out. Without it a pack proves inclusion, not completeness.',
      '  --report <file.md>   also write a short human-readable report',
      '',
      'Only sealed, plaintext agent.* entries are exported. Content is never in the pack: entries carry keyed commitments only.',
    ],
    run: cmdAgentPack,
  },
  'verify-pack': {
    summary: 'offline: verify an agent evidence pack, optionally against a pinned checkpoint',
    usage: 'clearstamp verify-pack --pack <file> [--checkpoint <file>] [--strict] [--report <file.md>] [--force]',
    options: { pack: { type: 'string' }, checkpoint: { type: 'string' }, strict: { type: 'boolean' }, report: { type: 'string' }, force: { type: 'boolean' } },
    help: [
      '  --pack <file>        evidence pack from `clearstamp agent-pack`',
      '  --checkpoint <file>  checkpoint you obtained independently; the pack must be anchored to exactly that block',
      '  --strict             also exit 2 when the pack is not complete or has any warning (gaps, open sessions, ...)',
      '  --report <file.md>   also write a short human-readable report',
      '',
      'Checks header hashes and links, every entry signature and schema, every inclusion proof, and the order of each session.',
      'With --checkpoint: exit 0 only if valid AND anchored, 2 otherwise. Without it: exit 0 if self-consistent, 2 if invalid.',
    ],
    run: cmdVerifyPack,
  },
  timestamp: {
    summary: 'get an RFC 3161 trusted timestamp for a checkpoint from a timestamping authority (TSA)',
    usage: 'clearstamp timestamp --checkpoint <file> --out <file.tsr> [--tsa <url>] [--force]',
    options: { checkpoint: { type: 'string' }, out: { type: 'string' }, tsa: { type: 'string' }, force: { type: 'boolean' } },
    help: [
      '  --checkpoint <file>  checkpoint JSON from `clearstamp checkpoint` (needs ledger, index and hash)',
      `  --out <file.tsr>     where to save the TSA reply (DER, refuses to overwrite)`,
      `  --tsa <url>          TSA endpoint (default ${timestamp.DEFAULT_TSA_URL})`,
      '  --force              allow --out to replace an existing regular file',
      '',
      'Sends only SHA-256(canonical JSON of {ledger, index, hash}) and a random nonce to the TSA. Checks the reply is granted,',
      'is for this digest and nonce, and that its signature verifies, then saves it. Prints the digest and genTime.',
      'Check the TSA certificate chain later with `clearstamp verify-timestamp --ca <tsa-ca.pem>`.',
    ],
    run: cmdTimestamp,
  },
  'verify-timestamp': {
    summary: 'offline: verify an RFC 3161 timestamp of a checkpoint (exit 0 valid, 2 invalid)',
    usage: 'clearstamp verify-timestamp --checkpoint <file> --tsr <file.tsr> (--ca <pem>... | --allow-untrusted-chain)',
    options: { checkpoint: { type: 'string' }, tsr: { type: 'string' }, ca: { type: 'string', multiple: true }, 'allow-untrusted-chain': { type: 'boolean' } },
    help: [
      '  --checkpoint <file>  the checkpoint JSON that was timestamped',
      '  --tsr <file.tsr>     TSA reply saved by `clearstamp timestamp` (a bare TimeStampToken is accepted too)',
      '  --ca <pem>           TSA CA certificate (PEM or DER) to check the chain against; repeat for several.',
      '                       The TSA certificate itself is accepted as a pinned trust anchor.',
      '',
      'Checks the message imprint, the signed attributes, the TSA signature, the ESS signing-certificate binding, the',
      'timeStamping key usage and the certificate validity at genTime. Without --ca the chain is NOT checked: the output says',
      '"chainTrusted": false with a TS_UNTRUSTED_CHAIN warning, and the exit code is 2 unless --allow-untrusted-chain is given.',
      'Revocation (CRL/OCSP) is not checked.',
      'Exit code 0 = valid, 2 = invalid or chain not checked, 1 = could not run (including an unreadable --ca file).',
    ],
    run: cmdVerifyTimestamp,
  },
  decrypt: {
    summary: 'offline: decrypt an encrypted entry payload to stdout',
    usage: 'clearstamp decrypt --entry <file> --key-file <path>',
    options: { entry: { type: 'string' }, 'key-file': { type: 'string' } },
    help: [
      '  --entry <file>     full signed entry JSON (a bare payload envelope cannot be decrypted: it is bound to its entry)',
      '  --key-file <path>  32 raw bytes or 64 hex chars',
      '',
      'REQUIRES a valid entry signature (refuses otherwise), then decrypts with the AAD { ledger, id, actor, type, keyId }.',
      'A ciphertext copied into a different entry fails to decrypt.',
    ],
    run: cmdDecrypt,
  },
};

function topHelp() {
  const w = Math.max(...Object.keys(COMMANDS).map((k) => k.length));
  return [
    'clearstamp: tamper-evident audit ledger',
    '',
    'Usage: clearstamp <command> [options]',
    '',
    'Commands:',
    ...Object.entries(COMMANDS).map(([k, c]) => `  ${k.padEnd(w)}  ${c.summary}`),
    '',
    'Run `clearstamp <command> --help` for options. Output is JSON on stdout; errors go to stderr.',
    'Environment: KRUGER_PASSPHRASE (keystore passphrase), KRUGER_ADMIN_TOKEN (serve, seal), KRUGER_ALLOWED_ACTORS (serve).',
    '',
  ].join('\n');
}

async function main(argv) {
  const [name, ...rest] = argv;
  if (name === undefined || name === '--help' || name === '-h' || name === 'help') {
    process.stdout.write(topHelp());
    return name === undefined ? 1 : 0;
  }
  if (name === '--version' || name === '-v') {
    process.stdout.write(`${require('../package.json').version}\n`);
    return 0;
  }
  const cmd = Object.prototype.hasOwnProperty.call(COMMANDS, name) ? COMMANDS[name] : null;
  if (!cmd) throw new CliError(`unknown command: ${name} (see: clearstamp --help)`);
  let parsed;
  try {
    parsed = parseArgs({
      args: rest,
      options: { ...cmd.options, help: { type: 'boolean', short: 'h' } },
      allowPositionals: false,
      strict: true,
    });
  } catch (e) {
    throw new CliError(`${name}: ${e.message.split('\n')[0]} (see: clearstamp ${name} --help)`);
  }
  if (parsed.values.help) {
    process.stdout.write(`${cmd.summary}\n\nUsage:\n  ${cmd.usage}\n\nOptions:\n${cmd.help.join('\n')}\n`);
    return 0;
  }
  await cmd.run(parsed.values);
  return process.exitCode || 0;
}

main(process.argv.slice(2)).then(
  (code) => { process.exitCode = code; },
  (e) => {
    process.stderr.write(`clearstamp: ${e instanceof CliError ? e.message : `unexpected error: ${e && e.stack ? e.stack : e}`}\n`);
    process.exitCode = e instanceof CliError ? e.exitCode : 1;
  },
);

'use strict';
// Offline tests for RFC 3161 timestamps.
//
// Fixtures in test/fixtures (no private keys are stored):
//   tsa-rsa.tsr.b64          reply from a local OpenSSL 3.0 TSA (`openssl ts -reply`), RSA PKCS#1 v1.5 / SHA-256 signer
//                            certificate issued directly by tsa-test-ca.crt; request nonce 1122334455667788
//   tsa-ecdsa-chain.tsr.b64  same TSA setup with an ECDSA P-256 signer under an intermediate CA embedded in the token;
//                            nonce 99aabbccddeeff00
//   tsa-rejected.tsr.b64     a real rejection reply from `openssl ts -reply` (status 2, "Error during signature generation.")
//   tsa-test-ca.crt          the local test root CA (PEM);  other-test-ca.crt  an unrelated test CA (PEM)
// All replies timestamp FIXTURE_CHECKPOINT below. The public TSAs (freetsa.org, timestamp.digicert.com) were not reachable
// when the fixtures were made, so they come from a local test CA; both verify with `openssl ts -verify`.
// test/tsa-sim.js signs further tokens in-process (RSA-PSS, Ed25519, tampering cases, a loopback TSA for the CLI).

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const ts = require('../src/timestamp');
const { TsaSim } = require('./tsa-sim');

const FIX = path.join(__dirname, 'fixtures');
const BIN = path.join(__dirname, '..', 'bin', 'clearstamp.js');
const b64 = (name) => Buffer.from(fs.readFileSync(path.join(FIX, name), 'utf8').replace(/\s+/g, ''), 'base64');
const CA = fs.readFileSync(path.join(FIX, 'tsa-test-ca.crt'), 'utf8');
const OTHER_CA = fs.readFileSync(path.join(FIX, 'other-test-ca.crt'), 'utf8');
const RSA_TSR = b64('tsa-rsa.tsr.b64');
const EC_TSR = b64('tsa-ecdsa-chain.tsr.b64');
const REJECTED_TSR = b64('tsa-rejected.tsr.b64');
const FIXTURE_CHECKPOINT = Object.freeze({ ledger: 'a'.repeat(64), index: 3, hash: 'b'.repeat(64) });
const FIXTURE_DIGEST_HEX = 'de009c17c1180fa74e339b28e2da76cd5fa74a08c215902c5dc7c35a3d5fb719';
const DIGEST = ts.checkpointDigest(FIXTURE_CHECKPOINT);

const codes = (list) => list.map((x) => x.code);
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'clearstamp-ts-'));

function flip(buf, i) {
  const b = Buffer.from(buf);
  b[i] ^= 0x01;
  return b;
}

// ------------------------------------------------------------------ digest and request

test('checkpointDigest hashes the canonical JSON of {ledger, index, hash} only', () => {
  assert.strictEqual(DIGEST.toString('hex'), FIXTURE_DIGEST_HEX);
  const manual = require('node:crypto').createHash('sha256')
    .update(`{"hash":"${'b'.repeat(64)}","index":3,"ledger":"${'a'.repeat(64)}"}`).digest('hex');
  assert.strictEqual(manual, FIXTURE_DIGEST_HEX);
  assert.ok(ts.checkpointDigest({ ...FIXTURE_CHECKPOINT, ts: '2026-01-01T00:00:00.000Z' }).equals(DIGEST), 'ts is not hashed');
  assert.ok(!ts.checkpointDigest({ ...FIXTURE_CHECKPOINT, index: 4 }).equals(DIGEST));
  for (const bad of [null, {}, { ...FIXTURE_CHECKPOINT, ledger: undefined }, { ...FIXTURE_CHECKPOINT, index: -1 }, { ...FIXTURE_CHECKPOINT, hash: 'B'.repeat(64) }]) {
    assert.throws(() => ts.checkpointDigest(bad), (e) => e.code === 'TS_CHECKPOINT_MALFORMED');
  }
});

test('buildTimestampRequest round-trips through parseTimestampRequest', () => {
  const der = ts.buildTimestampRequest(DIGEST, { nonce: Buffer.from('00f1e2d3c4b5a69788', 'hex') });
  const r = ts.parseTimestampRequest(der);
  assert.strictEqual(r.version, 1);
  assert.strictEqual(r.hashAlgorithm, 'sha256');
  assert.ok(r.digest.equals(DIGEST));
  assert.strictEqual(r.nonce, 'f1e2d3c4b5a69788');
  assert.strictEqual(r.certReq, true);
  assert.strictEqual(r.policy, null);

  const random = ts.parseTimestampRequest(ts.buildTimestampRequest(DIGEST));
  assert.match(random.nonce, /^[0-9a-f]{1,16}$/);
  const other = ts.parseTimestampRequest(ts.buildTimestampRequest(DIGEST));
  assert.notStrictEqual(random.nonce, other.nonce);

  const plain = ts.parseTimestampRequest(ts.buildTimestampRequest(FIXTURE_DIGEST_HEX, { nonce: false, certReq: false, policy: '1.2.3.4' }));
  assert.strictEqual(plain.nonce, null);
  assert.strictEqual(plain.certReq, false);
  assert.strictEqual(plain.policy, '1.2.3.4');
  // a nonce with the high bit set gets a leading zero byte so it stays a positive INTEGER
  assert.strictEqual(ts.parseTimestampRequest(ts.buildTimestampRequest(DIGEST, { nonce: 'ff00' })).nonce, 'ff00');
  assert.throws(() => ts.buildTimestampRequest(Buffer.alloc(31)), (e) => e.code === 'TS_BAD_INPUT');
});

test('DER helpers encode OIDs and integers as DER', () => {
  const { encOid, encInteger, decodeOid, parseDer } = ts.der;
  assert.strictEqual(encOid(ts.OID.sha256).toString('hex'), '0609608648016503040201');
  assert.strictEqual(decodeOid(parseDer(encOid('2.25.329800735698586629295641978511506172918'))), '2.25.329800735698586629295641978511506172918');
  assert.strictEqual(encInteger(0).toString('hex'), '020100');
  assert.strictEqual(encInteger(128).toString('hex'), '02020080');
  assert.strictEqual(encInteger(Buffer.from('000001', 'hex')).toString('hex'), '020101');
});

// ------------------------------------------------------------------ parsing the fixtures

test('parseTimestampResponse reads status and TSTInfo from a real OpenSSL TSA reply', () => {
  const r = ts.parseTimestampResponse(RSA_TSR);
  assert.deepStrictEqual(r.status, { status: 0, text: null, failInfo: null });
  assert.strictEqual(r.tstInfo.version, 1);
  assert.strictEqual(r.tstInfo.policy, '1.3.6.1.4.1.99999.1.1');
  assert.strictEqual(r.tstInfo.hashAlgorithm, 'sha256');
  assert.strictEqual(r.tstInfo.hashedMessage, FIXTURE_DIGEST_HEX);
  assert.strictEqual(r.tstInfo.nonce, '1122334455667788');
  assert.match(r.tstInfo.genTime, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/);
  assert.ok(!Number.isNaN(Date.parse(r.tstInfo.genTime)));
  assert.deepStrictEqual(r.tstInfo.accuracy, { seconds: 1, millis: 500, micros: 0 });
  assert.strictEqual(r.tstInfo.tsa, 'O=Tallyseal Test,CN=Tallyseal Test TSA RSA');
  assert.strictEqual(r.certificates, 1);
  // the bare token parses too, to the same TSTInfo
  const bare = ts.parseTimestampResponse(r.token);
  assert.strictEqual(bare.status, null);
  assert.deepStrictEqual(bare.tstInfo, r.tstInfo);
  assert.strictEqual(ts.parseTimestampResponse(EC_TSR).certificates, 2);
});

test('a rejected status is reported as TSA_REJECTED with the status details', () => {
  assert.throws(() => ts.parseTimestampResponse(REJECTED_TSR), (e) => e.code === 'TSA_REJECTED' && e.status.status === 2 && /signature generation/.test(e.message));
  assert.throws(() => ts.parseTimestampResponse(TsaSim.rejection('nope')), (e) => e.code === 'TSA_REJECTED' && e.status.failInfo[0] === 'badAlg');
  const v = ts.verifyTimestamp(REJECTED_TSR, DIGEST);
  assert.strictEqual(v.valid, false);
  assert.deepStrictEqual(codes(v.errors), ['TSA_REJECTED']);
});

// ------------------------------------------------------------------ verification of the fixtures

test('RSA fixture verifies: imprint, nonce, signature, and chain to the test CA', () => {
  const v = ts.verifyTimestamp(RSA_TSR, DIGEST, { nonce: '1122334455667788', trustedCerts: CA });
  assert.deepStrictEqual(v.errors, []);
  assert.deepStrictEqual(v.warnings, []);
  assert.strictEqual(v.valid, true);
  assert.strictEqual(v.chainTrusted, true);
  assert.strictEqual(v.genTime, ts.parseTimestampResponse(RSA_TSR).tstInfo.genTime);
});

test('ECDSA fixture verifies through the intermediate CA embedded in the token', () => {
  const v = ts.verifyTimestamp(EC_TSR, FIXTURE_DIGEST_HEX, { nonce: Buffer.from('99aabbccddeeff00', 'hex'), trustedCerts: [Buffer.from(CA)] });
  assert.deepStrictEqual(v.errors, []);
  assert.strictEqual(v.valid, true);
  assert.strictEqual(v.chainTrusted, true);
});

test('without trusted certs the signature is checked but the chain is not, and a warning says so', () => {
  const v = ts.verifyTimestamp(RSA_TSR, DIGEST);
  assert.strictEqual(v.valid, true);
  assert.strictEqual(v.chainTrusted, false);
  assert.deepStrictEqual(codes(v.warnings), ['TS_UNTRUSTED_CHAIN']);
  assert.match(v.warnings[0].message, /openssl ts -verify/);
});

test('a CA the TSA does not chain to fails with TS_CHAIN_UNTRUSTED', () => {
  const v = ts.verifyTimestamp(EC_TSR, DIGEST, { trustedCerts: OTHER_CA });
  assert.strictEqual(v.valid, false);
  assert.strictEqual(v.chainTrusted, false);
  assert.deepStrictEqual(codes(v.errors), ['TS_CHAIN_UNTRUSTED']);
  assert.deepStrictEqual(codes(ts.verifyTimestamp(RSA_TSR, DIGEST, { trustedCerts: 'not a pem' }).errors), ['TS_BAD_TRUST_ANCHOR']);
});

test('a different checkpoint fails with TS_IMPRINT_MISMATCH', () => {
  const other = ts.checkpointDigest({ ...FIXTURE_CHECKPOINT, index: 4 });
  const v = ts.verifyTimestamp(RSA_TSR, other, { trustedCerts: CA });
  assert.strictEqual(v.valid, false);
  assert.deepStrictEqual(codes(v.errors), ['TS_IMPRINT_MISMATCH']);
});

test('a wrong or missing nonce is reported', () => {
  assert.deepStrictEqual(codes(ts.verifyTimestamp(RSA_TSR, DIGEST, { nonce: '1122334455667789', trustedCerts: CA }).errors), ['TS_NONCE_MISMATCH']);
  const sim = new TsaSim();
  assert.deepStrictEqual(codes(ts.verifyTimestamp(sim.response({ digest: DIGEST }), DIGEST, { nonce: 'ab' }).errors), ['TS_NONCE_MISSING']);
});

test('a flipped byte in the signature fails with TS_SIGNATURE_INVALID (RSA and ECDSA)', () => {
  // SignerInfo is the last element of both fixtures and carries no unsigned attributes, so the signature ends the file
  for (const tsr of [RSA_TSR, EC_TSR]) {
    const v = ts.verifyTimestamp(flip(tsr, tsr.length - 1), DIGEST, { trustedCerts: CA });
    assert.strictEqual(v.valid, false);
    assert.ok(codes(v.errors).includes('TS_SIGNATURE_INVALID'), JSON.stringify(v.errors));
  }
});

test('a flipped byte in the TSTInfo fails (messageDigest no longer matches)', () => {
  const genTime = ts.parseTimestampResponse(RSA_TSR).tstInfo.genTime;
  const raw = Buffer.from(genTime.replace(/[-:T]/g, '').replace('Z', ''), 'latin1'); // GeneralizedTime digits
  const at = RSA_TSR.indexOf(raw);
  assert.ok(at > 0);
  const v = ts.verifyTimestamp(flip(RSA_TSR, at + 3), DIGEST, { trustedCerts: CA });
  assert.strictEqual(v.valid, false);
  assert.deepStrictEqual(codes(v.errors), ['TS_MESSAGE_DIGEST']);

  const imprintAt = RSA_TSR.indexOf(DIGEST);
  const v2 = ts.verifyTimestamp(flip(RSA_TSR, imprintAt), DIGEST, { trustedCerts: CA });
  assert.deepStrictEqual(codes(v2.errors).sort(), ['TS_IMPRINT_MISMATCH', 'TS_MESSAGE_DIGEST']);
});

test('malformed input never throws an uncoded error; verifyTimestamp never throws', () => {
  const inputs = [Buffer.alloc(0), Buffer.from([0x30]), Buffer.from([0x30, 0x80, 0, 0]), Buffer.from('hello'), RSA_TSR.subarray(0, 100),
    Buffer.concat([RSA_TSR, Buffer.from([0])]), Buffer.from([0x30, 0x84, 0xff, 0xff, 0xff, 0xff])];
  // deterministic pseudo-random byte flips and truncations of both fixtures
  let seed = 12345;
  const rnd = (n) => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % n; };
  for (let i = 0; i < 300; i++) {
    const src = i % 2 ? RSA_TSR : EC_TSR;
    inputs.push(i % 3 === 0 ? src.subarray(0, rnd(src.length)) : flip(src, rnd(src.length)));
  }
  for (const input of inputs) {
    try {
      ts.parseTimestampResponse(input);
    } catch (e) {
      assert.ok(['TS_MALFORMED', 'TSA_REJECTED'].includes(e.code), `uncoded error: ${e.stack}`);
    }
    const v = ts.verifyTimestamp(input, DIGEST, { trustedCerts: CA });
    assert.ok(Array.isArray(v.errors) && typeof v.valid === 'boolean');
    for (const e of v.errors) assert.match(e.code, /^TSA?_[A-Z_]+$/);
  }
  for (const bad of [undefined, null, 'string', 42, {}]) {
    const v = ts.verifyTimestamp(bad, DIGEST);
    assert.strictEqual(v.valid, false);
    assert.strictEqual(v.errors[0].code, 'TS_BAD_INPUT');
  }
  assert.deepStrictEqual(codes(ts.verifyTimestamp(RSA_TSR, Buffer.alloc(5)).errors), ['TS_BAD_INPUT']);
});

// ------------------------------------------------------------------ simulated TSA: algorithms and failure cases

test('RSA PKCS#1, RSA-PSS, ECDSA and Ed25519 tokens verify; a pinned TSA certificate counts as trusted', () => {
  for (const alg of ['rsa', 'pss', 'ec', 'ed25519']) {
    const sim = new TsaSim({ alg });
    const v = ts.verifyTimestamp(sim.response({ digest: DIGEST, nonce: '0abc' }), DIGEST, { nonce: 0xabc, trustedCerts: sim.certPem });
    assert.deepStrictEqual(v.errors, [], alg);
    assert.strictEqual(v.chainTrusted, true, alg);
  }
});

test('signed attribute and certificate checks catch tampering and unsuitable certificates', () => {
  const sim = new TsaSim();
  assert.deepStrictEqual(codes(ts.verifyTimestamp(sim.response({ digest: DIGEST, tamper: 'messageDigest' }), DIGEST).errors), ['TS_MESSAGE_DIGEST']);
  assert.deepStrictEqual(codes(ts.verifyTimestamp(sim.response({ digest: DIGEST, tamper: 'essCert' }), DIGEST).errors), ['TS_ESS_CERT_MISMATCH']);
  const noEss = ts.verifyTimestamp(sim.response({ digest: DIGEST, tamper: 'noEss' }), DIGEST);
  assert.strictEqual(noEss.valid, true);
  assert.ok(codes(noEss.warnings).includes('TS_NO_ESS_CERT_ID'));
  assert.deepStrictEqual(codes(ts.verifyTimestamp(sim.response({ digest: DIGEST, imprintOid: ts.OID.sha1 }), DIGEST).errors), ['TS_IMPRINT_ALGORITHM']);
  assert.deepStrictEqual(codes(ts.verifyTimestamp(new TsaSim({ eku: false }).response({ digest: DIGEST }), DIGEST).errors), ['TS_EKU_MISSING']);
  const old = new TsaSim({ notBefore: Date.now() - 10 * 86400000, notAfter: Date.now() - 5 * 86400000 });
  assert.deepStrictEqual(codes(ts.verifyTimestamp(old.response({ digest: DIGEST }), DIGEST).errors), ['TS_CERT_EXPIRED']);
  // token without certificates: verifiable only when the TSA certificate is supplied
  const bare = sim.response({ digest: DIGEST, includeCert: false });
  assert.deepStrictEqual(codes(ts.verifyTimestamp(bare, DIGEST).errors), ['TS_SIGNER_CERT_MISSING']);
  assert.strictEqual(ts.verifyTimestamp(bare, DIGEST, { trustedCerts: sim.certDer }).valid, true);
  // a token signed by one TSA does not verify against another TSA's certificate
  const v = ts.verifyTimestamp(bare, DIGEST, { trustedCerts: new TsaSim().certPem });
  assert.deepStrictEqual(codes(v.errors), ['TS_SIGNER_CERT_MISSING']);
});

// ------------------------------------------------------------------ requestTimestamp with an injected fetch

function fakeFetch(handler) {
  const calls = [];
  const fn = async (url, init) => {
    calls.push({ url, init });
    const { status = 200, body } = await handler(init);
    return { ok: status >= 200 && status < 300, status, headers: new Map(), arrayBuffer: async () => body };
  };
  fn.calls = calls;
  return fn;
}

test('requestTimestamp posts a timestamp query and checks digest and nonce of the reply', async () => {
  const sim = new TsaSim();
  const fetch = fakeFetch((init) => {
    const r = ts.parseTimestampRequest(Buffer.from(init.body));
    return { body: sim.response({ digest: r.digest, nonce: r.nonce }) };
  });
  const r = await ts.requestTimestamp(DIGEST, { url: 'https://tsa.example/tsr', fetch });
  assert.strictEqual(fetch.calls.length, 1);
  assert.strictEqual(fetch.calls[0].init.method, 'POST');
  assert.strictEqual(fetch.calls[0].init.headers['content-type'], 'application/timestamp-query');
  assert.ok(fetch.calls[0].init.signal);
  assert.strictEqual(r.digest, FIXTURE_DIGEST_HEX);
  assert.ok(Buffer.isBuffer(r.response) && Buffer.isBuffer(r.token));
  assert.strictEqual(ts.parseTimestampRequest(r.request).nonce, r.nonce);
  assert.strictEqual(ts.verifyTimestamp(r.response, DIGEST, { nonce: r.nonce, trustedCerts: sim.certPem }).valid, true);
});

test('requestTimestamp refuses wrong replies and reports transport errors with codes', async () => {
  const sim = new TsaSim();
  const reject = (code) => (e) => e.code === code;
  await assert.rejects(ts.requestTimestamp(DIGEST, { fetch: fakeFetch(() => ({ body: sim.response({ digest: DIGEST, nonce: '01' }) })) }), reject('TS_NONCE_MISMATCH'));
  await assert.rejects(ts.requestTimestamp(DIGEST, { fetch: fakeFetch((init) => ({ body: sim.response({ digest: Buffer.alloc(32), nonce: ts.parseTimestampRequest(Buffer.from(init.body)).nonce }) })) }), reject('TS_IMPRINT_MISMATCH'));
  await assert.rejects(ts.requestTimestamp(DIGEST, { fetch: fakeFetch(() => ({ body: TsaSim.rejection() })) }), reject('TSA_REJECTED'));
  await assert.rejects(ts.requestTimestamp(DIGEST, { fetch: fakeFetch(() => ({ status: 500, body: Buffer.alloc(0) })) }), reject('TSA_HTTP'));
  await assert.rejects(ts.requestTimestamp(DIGEST, { fetch: fakeFetch(() => ({ body: Buffer.from('<html>') })) }), reject('TS_MALFORMED'));
  await assert.rejects(ts.requestTimestamp(DIGEST, { fetch: async () => { throw new TypeError('fetch failed'); } }), reject('TSA_UNREACHABLE'));
  await assert.rejects(ts.requestTimestamp(DIGEST, { url: 'ftp://x', fetch: fakeFetch(() => ({})) }), reject('TSA_BAD_URL'));
});

// ------------------------------------------------------------------ CLI

function run(args) {
  const r = spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', timeout: 60000, stdin: 'ignore' });
  let json;
  try { json = JSON.parse(r.stdout); } catch { json = undefined; }
  return { status: r.status, stdout: r.stdout, stderr: r.stderr, json };
}

/** Async variant: the loopback TSA runs in this process, so the child must not block our event loop. */
function runAsync(args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [BIN, ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => { stdout += c; });
    child.stderr.on('data', (c) => { stderr += c; });
    child.on('close', (status) => {
      let json;
      try { json = JSON.parse(stdout); } catch { json = undefined; }
      resolve({ status, stdout, stderr, json });
    });
  });
}

function writeFixtureFiles(dir) {
  const cp = path.join(dir, 'checkpoint.json');
  fs.writeFileSync(cp, JSON.stringify({ ...FIXTURE_CHECKPOINT, ts: '2026-12-16T00:00:00.000Z' }));
  const tsr = path.join(dir, 'rsa.tsr');
  fs.writeFileSync(tsr, RSA_TSR);
  const ca = path.join(dir, 'ca.crt');
  fs.writeFileSync(ca, CA);
  return { cp, tsr, ca };
}

test('CLI verify-timestamp: exit 0 with --ca, 2 without it unless allowed, 2 for another checkpoint or bad data, 1 for a bad --ca', () => {
  const dir = tmp();
  const { cp, tsr, ca } = writeFixtureFiles(dir);
  const ok = run(['verify-timestamp', '--checkpoint', cp, '--tsr', tsr, '--ca', ca]);
  assert.strictEqual(ok.status, 0, ok.stderr);
  assert.strictEqual(ok.json.valid, true);
  assert.strictEqual(ok.json.chainTrusted, true);
  assert.strictEqual(ok.json.digest, FIXTURE_DIGEST_HEX);

  const noCa = run(['verify-timestamp', '--checkpoint', cp, '--tsr', tsr]);
  assert.strictEqual(noCa.status, 2, noCa.stderr);
  assert.strictEqual(noCa.json.chainTrusted, false);
  assert.deepStrictEqual(codes(noCa.json.warnings), ['TS_UNTRUSTED_CHAIN']);
  assert.match(noCa.stderr, /NOT checked/);
  const allowed = run(['verify-timestamp', '--checkpoint', cp, '--tsr', tsr, '--allow-untrusted-chain']);
  assert.strictEqual(allowed.status, 0, allowed.stderr);
  assert.match(allowed.stderr, /NOT checked/);
  const notACert = path.join(dir, 'not-a-cert.crt');
  fs.writeFileSync(notACert, 'hello');
  assert.strictEqual(run(['verify-timestamp', '--checkpoint', cp, '--tsr', tsr, '--ca', notACert]).status, 1);

  const other = path.join(dir, 'other.json');
  fs.writeFileSync(other, JSON.stringify({ ...FIXTURE_CHECKPOINT, index: 4 }));
  const bad = run(['verify-timestamp', '--checkpoint', other, '--tsr', tsr, '--ca', ca]);
  assert.strictEqual(bad.status, 2);
  assert.deepStrictEqual(codes(bad.json.errors), ['TS_IMPRINT_MISMATCH']);
  assert.match(bad.stderr, /INVALID/);

  const otherCa = path.join(dir, 'other-ca.crt');
  fs.writeFileSync(otherCa, OTHER_CA);
  assert.strictEqual(run(['verify-timestamp', '--checkpoint', cp, '--tsr', tsr, '--ca', otherCa]).status, 2);

  const garbage = path.join(dir, 'garbage.tsr');
  fs.writeFileSync(garbage, 'not der');
  const g = run(['verify-timestamp', '--checkpoint', cp, '--tsr', garbage]);
  assert.strictEqual(g.status, 2);
  assert.deepStrictEqual(codes(g.json.errors), ['TS_MALFORMED']);

  const noLedger = path.join(dir, 'noledger.json');
  fs.writeFileSync(noLedger, JSON.stringify({ index: 3, hash: 'b'.repeat(64) }));
  const nl = run(['verify-timestamp', '--checkpoint', noLedger, '--tsr', tsr]);
  assert.strictEqual(nl.status, 1);
  assert.match(nl.stderr, /ledger/);
  assert.strictEqual(run(['verify-timestamp', '--checkpoint', cp]).status, 1);
});

test('CLI timestamp against a loopback TSA writes the reply, refuses to overwrite, and verify-timestamp accepts it', async () => {
  const dir = tmp();
  const { cp } = writeFixtureFiles(dir);
  const sim = new TsaSim({ alg: 'ec' });
  const tsa = await sim.listen();
  try {
    const out = path.join(dir, 'cp.tsr');
    const r = await runAsync(['timestamp', '--checkpoint', cp, '--out', out, '--tsa', tsa.url]);
    assert.strictEqual(r.status, 0, r.stderr);
    assert.strictEqual(r.json.digest, FIXTURE_DIGEST_HEX);
    assert.ok(!Number.isNaN(Date.parse(r.json.genTime)));
    assert.strictEqual(tsa.requests.length, 1);
    assert.strictEqual(tsa.requests[0].contentType, 'application/timestamp-query');
    assert.ok(tsa.requests[0].request.digest.equals(DIGEST));
    assert.ok(fs.statSync(out).size > 0);

    const again = await runAsync(['timestamp', '--checkpoint', cp, '--out', out, '--tsa', tsa.url]);
    assert.strictEqual(again.status, 1);
    assert.match(again.stderr, /overwrite/);
    assert.strictEqual(tsa.requests.length, 1, 'no request is sent when the output file would be refused');
    assert.strictEqual((await runAsync(['timestamp', '--checkpoint', cp, '--out', out, '--tsa', tsa.url, '--force'])).status, 0);

    const pem = path.join(dir, 'sim.crt');
    fs.writeFileSync(pem, sim.certPem);
    const v = run(['verify-timestamp', '--checkpoint', cp, '--tsr', out, '--ca', pem]);
    assert.strictEqual(v.status, 0, v.stderr);
    assert.strictEqual(v.json.chainTrusted, true);
  } finally {
    await tsa.close();
  }
});

test('CLI timestamp reports a rejecting or unreachable TSA without writing a file', async () => {
  const dir = tmp();
  const { cp } = writeFixtureFiles(dir);
  const server = require('node:http').createServer((req, res) => {
    req.resume();
    req.on('end', () => res.end(TsaSim.rejection('policy not accepted')));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    const out = path.join(dir, 'x.tsr');
    const r = await runAsync(['timestamp', '--checkpoint', cp, '--out', out, '--tsa', `http://127.0.0.1:${port}/`]);
    assert.strictEqual(r.status, 1);
    assert.match(r.stderr, /policy not accepted/);
    assert.ok(!fs.existsSync(out));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
  // the server is closed now, so the same port refuses the connection
  const r2 = await runAsync(['timestamp', '--checkpoint', cp, '--out', path.join(dir, 'y.tsr'), '--tsa', `http://127.0.0.1:${port}/`]);
  assert.strictEqual(r2.status, 1);
  assert.match(r2.stderr, /failed/);
  assert.strictEqual(run(['timestamp', '--checkpoint', cp, '--out', path.join(dir, 'z.tsr'), '--tsa', 'ftp://x']).status, 1);
});

test('review fix: hostile OIDs and odd BMPStrings fail fast with TS_MALFORMED; verifyTimestamp never throws on null options', () => {
  const { decodeOid, parseDer } = ts.der;
  const huge = Buffer.concat([Buffer.from([0x06, 0x83, 0x01, 0x38, 0x80]), Buffer.alloc(80000 - 1, 0xff), Buffer.from([0x01])]);
  const t0 = Date.now();
  assert.throws(() => decodeOid(parseDer(huge)), (e) => e.code === 'TS_MALFORMED');
  assert.ok(Date.now() - t0 < 500);
  const r = ts.verifyTimestamp(RSA_TSR, ts.checkpointDigest(FIXTURE_CHECKPOINT), null);
  assert.strictEqual(r.valid, true);
});

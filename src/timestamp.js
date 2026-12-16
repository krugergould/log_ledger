'use strict';
// RFC 3161 trusted timestamps for ledger checkpoints.
//
// A Time-Stamping Authority (TSA) signs a statement "this hash existed at genTime". We send it a hash of a checkpoint and
// keep the signed reply next to the checkpoint. Anyone can later check the reply against the checkpoint without trusting
// the ledger operator for the time. Only the hash leaves this process.
//
// Pure node:crypto. The small DER encoder and parser below handle exactly the ASN.1 that RFC 3161 and CMS (RFC 5652) need;
// they are strict (definite lengths, single-byte tags, no trailing bytes) and every parse failure is an Error with a code.

const nodeCrypto = require('node:crypto');
const { canonicalize } = require('./canonical');

const DEFAULT_TSA_URL = 'https://freetsa.org/tsr';
const DEFAULT_TIMEOUT_MS = 15000;
const MAX_DER_BYTES = 1024 * 1024; // a timestamp reply is a few KB; refuse anything absurd before parsing it
const MAX_CHAIN_DEPTH = 8;
const HEX64 = /^[0-9a-f]{64}$/;

const OID = Object.freeze({
  sha1: '1.3.14.3.2.26',
  sha224: '2.16.840.1.101.3.4.2.4',
  sha256: '2.16.840.1.101.3.4.2.1',
  sha384: '2.16.840.1.101.3.4.2.2',
  sha512: '2.16.840.1.101.3.4.2.3',
  signedData: '1.2.840.113549.1.7.2',
  tstInfo: '1.2.840.113549.1.9.16.1.4',
  contentType: '1.2.840.113549.1.9.3',
  messageDigest: '1.2.840.113549.1.9.4',
  signingCertificate: '1.2.840.113549.1.9.16.2.12',
  signingCertificateV2: '1.2.840.113549.1.9.16.2.47',
  rsaEncryption: '1.2.840.113549.1.1.1',
  rsaPss: '1.2.840.113549.1.1.10',
  mgf1: '1.2.840.113549.1.1.8',
  ecPublicKey: '1.2.840.10045.2.1',
  ed25519: '1.3.101.112',
  extKeyUsage: '2.5.29.37',
  subjectKeyId: '2.5.29.14',
  timeStamping: '1.3.6.1.5.5.7.3.8',
});

const HASH_BY_OID = Object.freeze({
  [OID.sha1]: 'sha1', [OID.sha224]: 'sha224', [OID.sha256]: 'sha256', [OID.sha384]: 'sha384', [OID.sha512]: 'sha512',
});

// Signature algorithms we can verify. hash null = take it from the SignerInfo digestAlgorithm.
const SIG_ALGS = Object.freeze({
  [OID.rsaEncryption]: { kind: 'rsa', hash: null },
  '1.2.840.113549.1.1.5': { kind: 'rsa', hash: 'sha1' },
  '1.2.840.113549.1.1.11': { kind: 'rsa', hash: 'sha256' },
  '1.2.840.113549.1.1.12': { kind: 'rsa', hash: 'sha384' },
  '1.2.840.113549.1.1.13': { kind: 'rsa', hash: 'sha512' },
  '1.2.840.113549.1.1.14': { kind: 'rsa', hash: 'sha224' },
  [OID.rsaPss]: { kind: 'pss', hash: null },
  [OID.ecPublicKey]: { kind: 'ecdsa', hash: null },
  '1.2.840.10045.4.3.1': { kind: 'ecdsa', hash: 'sha224' },
  '1.2.840.10045.4.3.2': { kind: 'ecdsa', hash: 'sha256' },
  '1.2.840.10045.4.3.3': { kind: 'ecdsa', hash: 'sha384' },
  '1.2.840.10045.4.3.4': { kind: 'ecdsa', hash: 'sha512' },
  [OID.ed25519]: { kind: 'ed25519', hash: null },
});

const NAME_ATTRS = Object.freeze({
  '2.5.4.3': 'CN', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.5': 'serialNumber',
  '1.2.840.113549.1.9.1': 'emailAddress',
});

const FAIL_INFO_BITS = Object.freeze({
  0: 'badAlg', 2: 'badRequest', 5: 'badDataFormat', 14: 'timeNotAvailable', 15: 'unacceptedPolicy', 16: 'unacceptedExtension',
  17: 'addInfoNotAvailable', 25: 'systemFailure',
});

const T = Object.freeze({
  BOOLEAN: 0x01, INTEGER: 0x02, BIT_STRING: 0x03, OCTET_STRING: 0x04, NULL: 0x05, OID: 0x06, UTF8: 0x0c,
  SEQUENCE: 0x30, SET: 0x31, UTC_TIME: 0x17, GENERALIZED_TIME: 0x18, CTX0: 0xa0, CTX1: 0xa1, CTX3: 0xa3, CTX0_PRIM: 0x80,
});

function fail(code, message) {
  const e = new Error(message);
  e.code = code;
  return e;
}

const malformed = (msg) => fail('TS_MALFORMED', `malformed timestamp data: ${msg}`);

// ------------------------------------------------------------------ DER encoder

function encLength(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  for (let x = n; x > 0; x = Math.floor(x / 256)) bytes.unshift(x & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

/** tlv(tag, ...contentBuffers) -> one DER element. */
function tlv(tag, ...parts) {
  const content = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), encLength(content.length), content]);
}

const encSequence = (...parts) => tlv(T.SEQUENCE, ...parts);
/** SET OF: DER requires the encoded elements in ascending byte order. */
const encSetOf = (...parts) => tlv(T.SET, ...parts.slice().sort(Buffer.compare));
const encNull = () => Buffer.from([T.NULL, 0x00]);
const encBoolean = (v) => tlv(T.BOOLEAN, Buffer.from([v ? 0xff : 0x00]));
const encOctetString = (b) => tlv(T.OCTET_STRING, b);

/** Non-negative INTEGER from a number, bigint or unsigned big-endian Buffer, minimally encoded. */
function encInteger(v) {
  let b;
  if (Buffer.isBuffer(v)) {
    b = v;
  } else {
    const x = BigInt(v);
    if (x < 0n) throw new RangeError('encInteger: negative integers are not supported');
    let hex = x.toString(16);
    if (hex.length % 2) hex = `0${hex}`;
    b = Buffer.from(hex, 'hex');
  }
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  b = b.subarray(i);
  if (b.length === 0) b = Buffer.from([0]);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return tlv(T.INTEGER, b);
}

function encOid(oid) {
  if (typeof oid !== 'string' || !/^[0-2](\.\d+)+$/.test(oid)) throw new TypeError(`encOid: bad OID ${oid}`);
  const arcs = oid.split('.').map((a) => BigInt(a));
  if (arcs[0] < 2n && arcs[1] > 39n) throw new TypeError(`encOid: bad OID ${oid}`);
  const out = [];
  const push = (v) => {
    const groups = [Number(v & 0x7fn)];
    for (let x = v >> 7n; x > 0n; x >>= 7n) groups.unshift(Number(x & 0x7fn) | 0x80);
    out.push(...groups);
  };
  push(arcs[0] * 40n + arcs[1]);
  for (const a of arcs.slice(2)) push(a);
  return tlv(T.OID, Buffer.from(out));
}

/** GeneralizedTime "YYYYMMDDHHMMSS[.fff]Z" (DER: UTC, no trailing zeros in the fraction). */
function encGeneralizedTime(date) {
  const iso = new Date(date).toISOString(); // 2026-12-16T15:11:00.120Z
  let frac = iso.slice(20, 23).replace(/0+$/, '');
  frac = frac ? `.${frac}` : '';
  return tlv(T.GENERALIZED_TIME, Buffer.from(`${iso.slice(0, 19).replace(/[-:T]/g, '')}${frac}Z`, 'latin1'));
}

// ------------------------------------------------------------------ DER parser

/** Reads one element at pos (which must end by `end`). Nodes: { buf, tag, start, cStart, end }. */
function readTlv(buf, pos, end) {
  if (pos + 2 > end) throw malformed('truncated element');
  const tag = buf[pos];
  if ((tag & 0x1f) === 0x1f) throw malformed('multi-byte tags are not supported');
  let len = buf[pos + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0) throw malformed('indefinite length is not allowed in DER');
    if (n > 4) throw malformed('length field too large');
    if (pos + 2 + n > end) throw malformed('truncated length');
    if (buf[pos + 2] === 0) throw malformed('non-minimal length encoding');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[pos + 2 + i];
    if (len < 0x80) throw malformed('non-minimal length encoding');
    hdr += n;
  }
  const cStart = pos + hdr;
  if (cStart + len > end) throw malformed('element runs past its container');
  return { buf, tag, start: pos, cStart, end: cStart + len };
}

/** Parses a complete DER element: no trailing bytes. */
function parseDer(buf) {
  if (buf.length === 0) throw malformed('empty input');
  const n = readTlv(buf, 0, buf.length);
  if (n.end !== buf.length) throw malformed('trailing bytes after the DER element');
  return n;
}

const isConstructed = (n) => (n.tag & 0x20) !== 0;
const content = (n) => n.buf.subarray(n.cStart, n.end);
const encoded = (n) => n.buf.subarray(n.start, n.end);

function children(n) {
  if (!isConstructed(n)) throw malformed(`element with tag 0x${n.tag.toString(16)} is not constructed`);
  const out = [];
  for (let pos = n.cStart; pos < n.end;) {
    const c = readTlv(n.buf, pos, n.end);
    out.push(c);
    pos = c.end;
  }
  return out;
}

function expect(n, tag, what) {
  if (!n || n.tag !== tag) throw malformed(`expected ${what}`);
  return n;
}

function decodeOid(n) {
  expect(n, T.OID, 'OBJECT IDENTIFIER');
  const b = content(n);
  if (b.length === 0 || (b[b.length - 1] & 0x80)) throw malformed('bad OBJECT IDENTIFIER');
  if (b.length > 128) throw malformed('OBJECT IDENTIFIER too long'); // real OIDs are far shorter; bounds the work on hostile input
  const arcs = [];
  let v = 0n;
  let first = true;
  let arcBytes = 0;
  for (let i = 0; i < b.length; i++) {
    if (v === 0n && b[i] === 0x80) throw malformed('non-minimal OBJECT IDENTIFIER');
    if (++arcBytes > 20) throw malformed('OBJECT IDENTIFIER arc too large');
    v = (v << 7n) | BigInt(b[i] & 0x7f);
    if (b[i] & 0x80) continue;
    if (first) {
      const top = v < 40n ? 0n : v < 80n ? 1n : 2n;
      arcs.push(top, v - top * 40n);
      first = false;
    } else {
      arcs.push(v);
    }
    v = 0n;
    arcBytes = 0;
  }
  return arcs.join('.');
}

/** INTEGER content as unsigned hex without leading zeros ("0" for zero). Negative values are refused. */
function decodeIntegerHex(n) {
  expect(n, T.INTEGER, 'INTEGER');
  const b = content(n);
  if (b.length === 0) throw malformed('empty INTEGER');
  if (b[0] & 0x80) throw malformed('negative INTEGER');
  const hex = b.toString('hex').replace(/^0+/, '');
  return hex || '0';
}

function decodeSmallInt(n) {
  const hex = decodeIntegerHex(n);
  if (hex.length > 12) throw malformed('INTEGER too large');
  return parseInt(hex, 16);
}

function decodeBoolean(n) {
  expect(n, T.BOOLEAN, 'BOOLEAN');
  const b = content(n);
  if (b.length !== 1 || (b[0] !== 0x00 && b[0] !== 0xff)) throw malformed('bad BOOLEAN');
  return b[0] === 0xff;
}

function decodeOctets(n, what = 'OCTET STRING') {
  return content(expect(n, T.OCTET_STRING, what));
}

/** GeneralizedTime -> ISO 8601 string (fraction kept as given). */
function decodeGeneralizedTime(n) {
  expect(n, T.GENERALIZED_TIME, 'GeneralizedTime');
  const s = content(n).toString('latin1');
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d*[1-9]))?Z$/.exec(s);
  if (!m) throw malformed(`bad GeneralizedTime ${JSON.stringify(s.slice(0, 40))}`);
  const [, Y, M, D, h, mi, sec, frac] = m;
  const ms = Date.UTC(+Y, +M - 1, +D, +h, +mi, +sec);
  const d = new Date(ms);
  if (d.getUTCFullYear() !== +Y || d.getUTCMonth() !== +M - 1 || d.getUTCDate() !== +D || d.getUTCHours() !== +h
    || d.getUTCMinutes() !== +mi || d.getUTCSeconds() !== +sec) throw malformed(`GeneralizedTime out of range ${s}`);
  return `${Y}-${M}-${D}T${h}:${mi}:${sec}${frac ? `.${frac}` : ''}Z`;
}

function decodeString(n) {
  const b = content(n);
  if (n.tag === 0x1e) { // BMPString: UTF-16BE
    if (b.length % 2) throw malformed('BMPString has an odd number of bytes');
    const le = Buffer.from(b);
    le.swap16();
    return le.toString('utf16le');
  }
  return b.toString(n.tag === T.UTF8 ? 'utf8' : 'latin1');
}

/** X.501 Name -> "CN=...,O=..." (best effort, for display only; never used to make a trust decision). */
function decodeName(n) {
  expect(n, T.SEQUENCE, 'Name');
  const parts = [];
  for (const rdn of children(n)) {
    for (const atv of children(expect(rdn, T.SET, 'RelativeDistinguishedName'))) {
      const [type, value] = children(expect(atv, T.SEQUENCE, 'AttributeTypeAndValue'));
      const oid = decodeOid(type);
      parts.push(`${NAME_ATTRS[oid] || oid}=${value ? decodeString(value) : ''}`);
    }
  }
  return parts.join(',');
}

function decodeAlgorithm(n) {
  const k = children(expect(n, T.SEQUENCE, 'AlgorithmIdentifier'));
  if (k.length < 1 || k.length > 2) throw malformed('bad AlgorithmIdentifier');
  return { oid: decodeOid(k[0]), params: k[1] || null };
}

function toBuffer(x, what) {
  if (Buffer.isBuffer(x)) return x;
  if (x instanceof Uint8Array) return Buffer.from(x.buffer, x.byteOffset, x.byteLength);
  throw fail('TS_BAD_INPUT', `${what} must be a Buffer`);
}

// ------------------------------------------------------------------ checkpoint digest

/**
 * checkpointDigest(checkpoint) -> 32-byte Buffer.
 * Exactly: SHA-256 over the UTF-8 bytes of canonicalize({ hash, index, ledger }) (src/canonical.js: keys sorted, no
 * whitespace), e.g. {"hash":"<64 hex>","index":3,"ledger":"<64 hex>"}. Other checkpoint fields (ts) are not hashed: the block
 * hash already covers the block's ts, and the ledger id ties the checkpoint to one ledger.
 */
function checkpointDigest(checkpoint) {
  const cp = checkpoint;
  if (!cp || typeof cp !== 'object') throw fail('TS_CHECKPOINT_MALFORMED', 'checkpoint must be an object');
  if (typeof cp.ledger !== 'string' || !HEX64.test(cp.ledger)) {
    throw fail('TS_CHECKPOINT_MALFORMED', 'checkpoint needs the 64-hex `ledger` id (`clearstamp checkpoint` includes it)');
  }
  if (!Number.isSafeInteger(cp.index) || cp.index < 0) throw fail('TS_CHECKPOINT_MALFORMED', 'checkpoint index must be a non-negative integer');
  if (typeof cp.hash !== 'string' || !HEX64.test(cp.hash)) throw fail('TS_CHECKPOINT_MALFORMED', 'checkpoint hash must be 64 lowercase hex chars');
  return nodeCrypto.createHash('sha256').update(canonicalize({ ledger: cp.ledger, index: cp.index, hash: cp.hash })).digest();
}

function toDigest(digest) {
  if (typeof digest === 'string' && HEX64.test(digest)) return Buffer.from(digest, 'hex');
  if ((Buffer.isBuffer(digest) || digest instanceof Uint8Array) && digest.length === 32) return Buffer.from(digest);
  throw fail('TS_BAD_INPUT', 'digest must be a 32-byte Buffer (SHA-256) or 64 hex chars');
}

/** Nonce: Buffer (unsigned big-endian), bigint, non-negative safe integer or hex string -> normalized hex ("0" for zero). */
function normalizeNonce(nonce) {
  let hex;
  if (Buffer.isBuffer(nonce) || nonce instanceof Uint8Array) hex = Buffer.from(nonce).toString('hex');
  else if (typeof nonce === 'bigint' && nonce >= 0n) hex = nonce.toString(16);
  else if (Number.isSafeInteger(nonce) && nonce >= 0) hex = nonce.toString(16);
  else if (typeof nonce === 'string' && /^(0x)?[0-9a-fA-F]+$/.test(nonce)) hex = nonce.replace(/^0x/, '');
  else throw fail('TS_BAD_INPUT', 'nonce must be a Buffer, bigint, non-negative integer or hex string');
  hex = hex.toLowerCase().replace(/^0+/, '');
  return hex || '0';
}

// ------------------------------------------------------------------ request

const sha256Algorithm = () => encSequence(encOid(OID.sha256), encNull());

/**
 * buildTimestampRequest(digest, { nonce, certReq = true, policy }) -> DER Buffer of a TimeStampReq:
 *   { version 1, messageImprint { sha256, digest }, reqPolicy?, nonce, certReq }
 * nonce defaults to 8 random bytes; pass nonce: false to leave it out (not recommended: the nonce stops a stale reply
 * being replayed to you). Read the nonce back with parseTimestampRequest.
 */
function buildTimestampRequest(digest, { nonce, certReq = true, policy } = {}) {
  const d = toDigest(digest);
  const parts = [encInteger(1), encSequence(sha256Algorithm(), encOctetString(d))];
  if (policy !== undefined) parts.push(encOid(policy));
  if (nonce !== false) {
    const hex = normalizeNonce(nonce === undefined ? nodeCrypto.randomBytes(8) : nonce);
    parts.push(encInteger(Buffer.from(hex.length % 2 ? `0${hex}` : hex, 'hex')));
  }
  if (certReq) parts.push(encBoolean(true)); // DEFAULT FALSE: DER omits it when false
  return encSequence(...parts);
}

/** parseTimestampRequest(der) -> { version, hashAlgorithm, digest, policy, nonce, certReq }. Throws TS_MALFORMED. */
function parseTimestampRequest(der) {
  const buf = toBuffer(der, 'request');
  const k = children(expect(parseDer(buf), T.SEQUENCE, 'TimeStampReq'));
  const version = decodeSmallInt(k[0]);
  const mi = parseMessageImprint(k[1]);
  const out = { version, hashAlgorithm: HASH_BY_OID[mi.oid] || mi.oid, digest: mi.hash, policy: null, nonce: null, certReq: false };
  let i = 2;
  if (k[i] && k[i].tag === T.OID) out.policy = decodeOid(k[i++]);
  if (k[i] && k[i].tag === T.INTEGER) out.nonce = decodeIntegerHex(k[i++]);
  if (k[i] && k[i].tag === T.BOOLEAN) out.certReq = decodeBoolean(k[i++]);
  if (k[i] && k[i].tag === T.CTX0) i++; // extensions
  if (i !== k.length) throw malformed('unexpected field in TimeStampReq');
  return out;
}

function parseMessageImprint(n) {
  const k = children(expect(n, T.SEQUENCE, 'MessageImprint'));
  if (k.length !== 2) throw malformed('bad MessageImprint');
  const alg = decodeAlgorithm(k[0]);
  checkNoParams(alg, 'the message imprint algorithm');
  return { oid: alg.oid, hash: Buffer.from(decodeOctets(k[1], 'hashedMessage')) };
}

// ------------------------------------------------------------------ response

function decodeStatusInfo(n) {
  const k = children(expect(n, T.SEQUENCE, 'PKIStatusInfo'));
  const status = decodeSmallInt(k[0]);
  let text = null;
  let failInfo = null;
  let i = 1;
  if (k[i] && k[i].tag === T.SEQUENCE) {
    text = children(k[i]).map(decodeString).join('; ');
    i++;
  }
  if (k[i] && k[i].tag === T.BIT_STRING) {
    const b = content(k[i]);
    const names = [];
    for (let bit = 0; bit < (b.length - 1) * 8; bit++) {
      if ((b[1 + (bit >> 3)] >> (7 - (bit & 7))) & 1) names.push(FAIL_INFO_BITS[bit] || `bit${bit}`);
    }
    failInfo = names;
    i++;
  }
  if (i !== k.length) throw malformed('unexpected field in PKIStatusInfo');
  return { status, text, failInfo };
}

function decodeAccuracy(n) {
  const acc = { seconds: 0, millis: 0, micros: 0 };
  for (const c of children(n)) {
    if (c.tag === T.INTEGER) acc.seconds = decodeSmallInt(c);
    else if (c.tag === 0x80) acc.millis = decodeSmallInt({ ...c, tag: T.INTEGER });
    else if (c.tag === 0x81) acc.micros = decodeSmallInt({ ...c, tag: T.INTEGER });
    else throw malformed('bad Accuracy');
  }
  return acc;
}

function decodeTstInfo(buf) {
  const k = children(expect(parseDer(buf), T.SEQUENCE, 'TSTInfo'));
  if (k.length < 5) throw malformed('TSTInfo is missing fields');
  const mi = parseMessageImprint(k[2]);
  const info = {
    version: decodeSmallInt(k[0]),
    policy: decodeOid(k[1]),
    hashAlgorithm: HASH_BY_OID[mi.oid] || mi.oid,
    hashOid: mi.oid,
    hashedMessage: mi.hash.toString('hex'),
    serialNumber: decodeIntegerHex(k[3]),
    genTime: decodeGeneralizedTime(k[4]),
    accuracy: null,
    ordering: false,
    nonce: null,
    tsa: null,
  };
  let i = 5;
  if (k[i] && k[i].tag === T.SEQUENCE) info.accuracy = decodeAccuracy(k[i++]);
  if (k[i] && k[i].tag === T.BOOLEAN) info.ordering = decodeBoolean(k[i++]);
  if (k[i] && k[i].tag === T.INTEGER) info.nonce = decodeIntegerHex(k[i++]);
  if (k[i] && k[i].tag === T.CTX0) {
    const [gn] = children(k[i++]);
    // GeneralName: directoryName is [4] EXPLICIT Name; other forms are shown by their tag only
    info.tsa = gn && gn.tag === 0xa4 ? decodeName(children(gn)[0]) : gn ? `GeneralName[${gn.tag & 0x1f}]` : null;
  }
  if (k[i] && k[i].tag === T.CTX1) i++; // extensions
  if (i !== k.length) throw malformed('unexpected field in TSTInfo');
  if (info.version !== 1) throw malformed(`unsupported TSTInfo version ${info.version}`);
  return info;
}

function decodeAttributes(n) {
  const attrs = new Map();
  for (const a of children(n)) {
    const [type, values, ...rest] = children(expect(a, T.SEQUENCE, 'Attribute'));
    if (rest.length) throw malformed('bad Attribute');
    const oid = decodeOid(type);
    if (attrs.has(oid)) throw malformed(`duplicate signed attribute ${oid}`);
    attrs.set(oid, children(expect(values, T.SET, 'attribute values')));
  }
  return attrs;
}

function decodeSignerInfo(n) {
  const k = children(expect(n, T.SEQUENCE, 'SignerInfo'));
  let i = 0;
  const version = decodeSmallInt(k[i++]);
  const sidNode = k[i++];
  let sid;
  if (sidNode && sidNode.tag === T.SEQUENCE) {
    const [issuer, serial] = children(sidNode);
    sid = { issuer: Buffer.from(encoded(expect(issuer, T.SEQUENCE, 'issuer Name'))), serial: decodeIntegerHex(serial) };
  } else if (sidNode && sidNode.tag === T.CTX0_PRIM) {
    sid = { ski: Buffer.from(content(sidNode)) };
  } else {
    throw malformed('bad SignerIdentifier');
  }
  const digestAlgorithm = decodeAlgorithm(k[i++]);
  let signedAttrs = null;
  let signedAttrsDer = null;
  if (k[i] && k[i].tag === T.CTX0) {
    // The signature covers the DER of SignedAttributes with the universal SET tag, not the [0] IMPLICIT tag it is stored with.
    signedAttrsDer = Buffer.from(encoded(k[i]));
    signedAttrsDer[0] = T.SET;
    signedAttrs = decodeAttributes(k[i++]);
  }
  const signatureAlgorithm = decodeAlgorithm(k[i++]);
  const signature = Buffer.from(decodeOctets(k[i++], 'signature'));
  if (k[i] && k[i].tag === T.CTX1) i++; // unsigned attributes
  if (i !== k.length) throw malformed('unexpected field in SignerInfo');
  return { version, sid, digestAlgorithm, signedAttrs, signedAttrsDer, signatureAlgorithm, signature };
}

/** ContentInfo(SignedData) -> its parts. */
function decodeToken(n) {
  const ci = children(expect(n, T.SEQUENCE, 'ContentInfo'));
  if (ci.length !== 2) throw malformed('bad ContentInfo');
  const contentType = decodeOid(ci[0]);
  if (contentType !== OID.signedData) throw malformed(`token is not CMS SignedData (${contentType})`);
  const [sdNode, ...extra] = children(expect(ci[1], T.CTX0, '[0] content'));
  if (extra.length) throw malformed('bad ContentInfo content');
  const k = children(expect(sdNode, T.SEQUENCE, 'SignedData'));
  let i = 0;
  const version = decodeSmallInt(k[i++]);
  const digestAlgorithms = children(expect(k[i++], T.SET, 'digestAlgorithms')).map((a) => decodeAlgorithm(a).oid);
  const encap = children(expect(k[i++], T.SEQUENCE, 'EncapsulatedContentInfo'));
  const eContentType = decodeOid(encap[0]);
  if (encap.length !== 2) throw malformed('timestamp token has no encapsulated TSTInfo');
  const [octets, ...rest] = children(expect(encap[1], T.CTX0, '[0] eContent'));
  if (rest.length) throw malformed('bad eContent');
  const eContent = Buffer.from(decodeOctets(octets, 'eContent (primitive OCTET STRING)'));
  const certificates = [];
  if (k[i] && k[i].tag === T.CTX0) {
    for (const c of children(k[i++])) if (c.tag === T.SEQUENCE) certificates.push(Buffer.from(encoded(c)));
  }
  if (k[i] && k[i].tag === T.CTX1) i++; // CRLs
  const signerInfos = children(expect(k[i++], T.SET, 'signerInfos')).map(decodeSignerInfo);
  if (i !== k.length) throw malformed('unexpected field in SignedData');
  if (version !== 3) throw malformed(`SignedData version must be 3, found ${version}`);
  for (const si of signerInfos) {
    if (si.version !== (si.sid.ski ? 3 : 1)) throw malformed(`SignerInfo version ${si.version} does not fit its signer identifier`);
    if (!digestAlgorithms.includes(si.digestAlgorithm.oid)) throw malformed('the signer digest algorithm is not listed in SignedData digestAlgorithms');
  }
  return { version, digestAlgorithms, eContentType, eContent, tstInfo: decodeTstInfo(eContent), certificates, signerInfos };
}

/** Accepts a full TimeStampResp or a bare TimeStampToken. Throws TS_MALFORMED or TSA_REJECTED. */
function decodeResponse(der) {
  const buf = toBuffer(der, 'timestamp response');
  if (buf.length > MAX_DER_BYTES) throw malformed(`input larger than ${MAX_DER_BYTES} bytes`);
  const top = expect(parseDer(buf), T.SEQUENCE, 'TimeStampResp or TimeStampToken');
  const k = children(top);
  if (k[0] && k[0].tag === T.OID) return { status: null, tokenNode: top, token: decodeToken(top) };
  if (k.length < 1 || k.length > 2) throw malformed('bad TimeStampResp');
  const status = decodeStatusInfo(k[0]);
  if (status.status !== 0 && status.status !== 1) {
    const names = ['granted', 'grantedWithMods', 'rejection', 'waiting', 'revocationWarning', 'revocationNotification'];
    const e = fail('TSA_REJECTED', `the TSA did not grant the timestamp: status ${status.status} (${names[status.status] || 'unknown'})`
      + `${status.text ? `: ${status.text}` : ''}${status.failInfo && status.failInfo.length ? ` [${status.failInfo.join(', ')}]` : ''}`);
    e.status = status;
    throw e;
  }
  if (!k[1]) throw malformed('granted response carries no TimeStampToken');
  return { status, tokenNode: k[1], token: decodeToken(k[1]) };
}

/**
 * parseTimestampResponse(der) -> { status, token, tstInfo, certificates }
 *   status: { status: 0|1, text, failInfo } (null when `der` is a bare TimeStampToken)
 *   token: DER Buffer of the TimeStampToken (CMS SignedData ContentInfo)
 *   tstInfo: { version, policy, hashAlgorithm, hashedMessage (hex), serialNumber (hex), genTime (ISO), accuracy, ordering,
 *              nonce (hex|null), tsa (string|null) }
 * Parsing checks structure only; it does not check the signature. Use verifyTimestamp for that.
 * Throws TSA_REJECTED (status other than granted/grantedWithMods; e.status has details) or TS_MALFORMED.
 */
function parseTimestampResponse(der) {
  const r = decodeResponse(der);
  const { hashOid, ...tstInfo } = r.token.tstInfo;
  return { status: r.status, token: Buffer.from(encoded(r.tokenNode)), tstInfo, certificates: r.token.certificates.length };
}

// ------------------------------------------------------------------ certificates

/** Reads what X509Certificate does not expose in a form we can compare: raw issuer, serial and extensions. */
function decodeCertificate(der) {
  const [tbs] = children(expect(parseDer(der), T.SEQUENCE, 'Certificate'));
  const k = children(expect(tbs, T.SEQUENCE, 'TBSCertificate'));
  let i = 0;
  if (k[i] && k[i].tag === T.CTX0) i++; // version
  const serial = decodeIntegerHex(k[i++]);
  i++; // signature algorithm
  const issuer = Buffer.from(encoded(expect(k[i++], T.SEQUENCE, 'issuer')));
  i += 3; // validity, subject, subjectPublicKeyInfo
  const extensions = new Map();
  for (; i < k.length; i++) {
    if (k[i].tag !== T.CTX3) continue;
    for (const ext of children(expect(children(k[i])[0], T.SEQUENCE, 'Extensions'))) {
      const e = children(expect(ext, T.SEQUENCE, 'Extension'));
      const oid = decodeOid(e[0]);
      const critical = e.length === 3 ? decodeBoolean(e[1]) : false;
      if (extensions.has(oid)) throw malformed(`certificate repeats extension ${oid}`);
      extensions.set(oid, { critical, value: Buffer.from(decodeOctets(e[e.length - 1], 'extnValue')) });
    }
  }
  return { der, serial, issuer, extensions };
}

function parseCertList(list, label) {
  if (list === undefined || list === null) return [];
  const items = Array.isArray(list) ? list : [list];
  const out = [];
  for (const item of items) {
    const text = typeof item === 'string' ? item : Buffer.isBuffer(item) && item.includes('-----BEGIN') ? item.toString('latin1') : null;
    const ders = [];
    if (text !== null) {
      const re = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
      for (let m = re.exec(text); m; m = re.exec(text)) ders.push(Buffer.from(m[1].replace(/\s+/g, ''), 'base64'));
      if (!ders.length) throw fail('TS_BAD_TRUST_ANCHOR', `${label}: no PEM certificate found`);
    } else if (Buffer.isBuffer(item) || item instanceof Uint8Array) {
      ders.push(Buffer.from(item));
    } else {
      throw fail('TS_BAD_TRUST_ANCHOR', `${label}: each certificate must be PEM text or a DER Buffer`);
    }
    for (const der of ders) {
      try {
        out.push(new nodeCrypto.X509Certificate(der));
      } catch (e) {
        throw fail('TS_BAD_TRUST_ANCHOR', `${label}: cannot read certificate (${e.code || e.message})`);
      }
    }
  }
  return out;
}

function x509(der, what) {
  try {
    return new nodeCrypto.X509Certificate(der);
  } catch (e) {
    throw malformed(`cannot read ${what} (${e.code || e.message})`);
  }
}

/** Digest, PKCS#1 v1.5, ECDSA and Ed25519 AlgorithmIdentifiers carry no parameters (absent or NULL). */
function checkNoParams(alg, what) {
  if (alg.params && !(alg.params.tag === T.NULL && alg.params.end === alg.params.cStart)) throw malformed(`unexpected parameters in ${what}`);
}

function sidMatches(sid, info) {
  if (sid.ski) {
    const ext = info.extensions.get(OID.subjectKeyId);
    if (!ext) return false;
    try {
      return decodeOctets(parseDer(ext.value)).equals(sid.ski);
    } catch {
      return false;
    }
  }
  return sid.serial === info.serial && sid.issuer.equals(info.issuer);
}

const issuedBy = (child, parent) => {
  try {
    return child.checkIssued(parent) && child.verify(parent.publicKey);
  } catch {
    return false;
  }
};

function validAt(x509, ms) {
  const from = Date.parse(x509.validFrom);
  const to = Date.parse(x509.validTo);
  return !Number.isNaN(from) && !Number.isNaN(to) && ms >= from && ms <= to;
}

// ------------------------------------------------------------------ signature

function pssParams(params) {
  // RSASSA-PSS-params: [0] hashAlgorithm (default sha1), [1] maskGenAlgorithm (default mgf1 sha1), [2] saltLength (default 20)
  const p = { hash: 'sha1', mgfHash: 'sha1', saltLength: 20 };
  if (!params || params.tag === T.NULL) return p;
  for (const c of children(expect(params, T.SEQUENCE, 'RSASSA-PSS-params'))) {
    const [inner] = children(c);
    if (c.tag === 0xa0) p.hash = HASH_BY_OID[decodeAlgorithm(inner).oid] || 'unknown';
    else if (c.tag === 0xa1) {
      const mgf = decodeAlgorithm(inner);
      if (mgf.oid !== OID.mgf1 || !mgf.params) p.mgfHash = 'unknown';
      else p.mgfHash = HASH_BY_OID[decodeAlgorithm(mgf.params).oid] || 'unknown';
    } else if (c.tag === 0xa2) p.saltLength = decodeSmallInt(inner);
    else if (c.tag === 0xa3) { if (decodeSmallInt(inner) !== 1) p.hash = 'unknown'; }
  }
  return p;
}

/** Returns null when the signature verifies, otherwise { code, message }. */
function checkSignature(si, digestHash, cert) {
  const alg = SIG_ALGS[si.signatureAlgorithm.oid];
  if (!alg) return { code: 'TS_UNSUPPORTED_ALGORITHM', message: `unsupported signature algorithm ${si.signatureAlgorithm.oid}` };
  let key;
  try {
    key = cert.publicKey;
  } catch (e) {
    return { code: 'TS_MALFORMED', message: `malformed timestamp data: cannot read a certificate public key (${e.code || e.message})` };
  }
  const keyType = key.asymmetricKeyType;
  const data = si.signedAttrsDer;
  let ok;
  try {
    if (alg.kind === 'ed25519') {
      if (keyType !== 'ed25519') return { code: 'TS_KEY_MISMATCH', message: `Ed25519 signature but the signer key is ${keyType}` };
      ok = nodeCrypto.verify(null, data, key, si.signature);
    } else if (alg.kind === 'pss') {
      if (keyType !== 'rsa' && keyType !== 'rsa-pss') return { code: 'TS_KEY_MISMATCH', message: `RSA-PSS signature but the signer key is ${keyType}` };
      const p = pssParams(si.signatureAlgorithm.params);
      if (p.hash === 'sha1' || p.mgfHash === 'sha1') return { code: 'TS_WEAK_ALGORITHM', message: 'RSA-PSS with SHA-1 is not accepted' };
      if (p.hash === 'unknown' || p.mgfHash !== p.hash) return { code: 'TS_UNSUPPORTED_ALGORITHM', message: 'unsupported RSA-PSS parameters (MGF1 must use the same hash)' };
      ok = nodeCrypto.verify(p.hash, data, { key, padding: nodeCrypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: p.saltLength }, si.signature);
    } else {
      const hash = alg.hash || digestHash;
      if (hash === 'sha1') return { code: 'TS_WEAK_ALGORITHM', message: 'signatures with SHA-1 are not accepted' };
      if (alg.hash && alg.hash !== digestHash) return { code: 'TS_ALGORITHM_MISMATCH', message: `signature hash ${alg.hash} differs from the signer digest ${digestHash}` };
      if (alg.kind === 'rsa') {
        if (keyType !== 'rsa') return { code: 'TS_KEY_MISMATCH', message: `RSA signature but the signer key is ${keyType}` };
        ok = nodeCrypto.verify(hash, data, { key, padding: nodeCrypto.constants.RSA_PKCS1_PADDING }, si.signature);
      } else {
        if (keyType !== 'ec') return { code: 'TS_KEY_MISMATCH', message: `ECDSA signature but the signer key is ${keyType}` };
        ok = nodeCrypto.verify(hash, data, { key, dsaEncoding: 'der' }, si.signature);
      }
    }
  } catch {
    ok = false;
  }
  return ok ? null : { code: 'TS_SIGNATURE_INVALID', message: 'the TSA signature over the signed attributes does not verify' };
}

/** ESS signing-certificate(-v2) attribute: binds the signature to one certificate. Returns null or { code, message }. */
function checkEssCertId(attrs, signerDer) {
  const v2 = attrs.get(OID.signingCertificateV2);
  const v1 = attrs.get(OID.signingCertificate);
  const node = (v2 || v1 || [])[0];
  if (!node) return { warning: true, code: 'TS_NO_ESS_CERT_ID', message: 'no ESS signing-certificate attribute; the signer certificate is not bound by the signature' };
  const [certs] = children(expect(node, T.SEQUENCE, 'SigningCertificate'));
  const [first] = children(expect(certs, T.SEQUENCE, 'ESSCertID list'));
  const k = children(expect(first, T.SEQUENCE, 'ESSCertID'));
  let hash = 'sha1';
  let i = 0;
  if (v2) {
    hash = 'sha256';
    if (k[0] && k[0].tag === T.SEQUENCE) hash = HASH_BY_OID[decodeAlgorithm(k[i++]).oid] || null;
  }
  if (!hash) return { code: 'TS_UNSUPPORTED_ALGORITHM', message: 'unsupported hash in the ESS signing-certificate attribute' };
  const certHash = decodeOctets(k[i], 'certHash');
  if (!nodeCrypto.createHash(hash).update(signerDer).digest().equals(certHash)) {
    return { code: 'TS_ESS_CERT_MISMATCH', message: 'the ESS signing-certificate attribute names a different certificate than the one that signed' };
  }
  return null;
}

function checkEku(info) {
  const ext = info.extensions.get(OID.extKeyUsage);
  if (!ext) return [{ code: 'TS_EKU_MISSING', message: 'signer certificate has no extended key usage; RFC 3161 requires timeStamping' }];
  let usages;
  try {
    usages = children(expect(parseDer(ext.value), T.SEQUENCE, 'ExtKeyUsage')).map(decodeOid);
  } catch {
    return [{ code: 'TS_EKU_UNREADABLE', message: 'cannot read the signer certificate extended key usage' }];
  }
  if (!usages.includes(OID.timeStamping)) return [{ code: 'TS_EKU_MISSING', message: 'signer certificate is not issued for timeStamping (EKU 1.3.6.1.5.5.7.3.8)' }];
  const out = [];
  if (!ext.critical) out.push({ warning: true, code: 'TS_EKU_NOT_CRITICAL', message: 'timeStamping extended key usage is not marked critical (RFC 3161 requires it)' });
  if (usages.length > 1) out.push({ warning: true, code: 'TS_EKU_EXTRA', message: 'signer certificate allows other usages besides timeStamping' });
  return out;
}

// ------------------------------------------------------------------ verify

/**
 * verifyTimestamp(tsr, digest, { nonce, trustedCerts }) -> { valid, genTime, serialNumber, policy, tsa, chainTrusted, errors, warnings }
 *   tsr: DER Buffer of a TimeStampResp or a bare TimeStampToken.
 *   digest: the 32-byte digest that was timestamped (checkpointDigest(checkpoint)).
 *   nonce: when given, the token must carry this nonce.
 *   trustedCerts: PEM text / DER Buffers (or arrays of them) of the TSA's CA, or of the TSA certificate itself.
 * valid means: imprint matches, signature verifies with the signer certificate, the certificate is a timeStamping
 * certificate valid at genTime, and (only when trustedCerts is given) it chains to one of them. Without trustedCerts the
 * chain is NOT checked: chainTrusted stays false and a TS_UNTRUSTED_CHAIN warning says so. Revocation is never checked.
 * Never throws: every problem is reported as { code, message } in errors or warnings.
 */
function verifyTimestamp(tsr, digest, opts) {
  const { nonce, trustedCerts } = opts && typeof opts === 'object' ? opts : {};
  const errors = [];
  const warnings = [];
  const res = { valid: false, genTime: null, serialNumber: null, policy: null, tsa: null, chainTrusted: false, errors, warnings };
  const add = (x) => (x.warning ? warnings : errors).push({ code: x.code, message: x.message });
  try {
    runVerify(tsr, digest, { nonce, trustedCerts }, res, add);
  } catch (e) {
    errors.push({ code: (e && typeof e.code === 'string' && /^TSA?_/.test(e.code)) ? e.code : 'TS_MALFORMED', message: (e && e.message) || String(e) });
  }
  res.valid = errors.length === 0;
  if (!res.valid) res.chainTrusted = false;
  return res;
}

function runVerify(tsr, digest, { nonce, trustedCerts }, res, add) {
  const want = toDigest(digest);
  const wantNonce = nonce === undefined || nonce === null ? null : normalizeNonce(nonce);
  const trusted = parseCertList(trustedCerts, 'trustedCerts');
  const { token } = decodeResponse(tsr);
  const info = token.tstInfo;
  res.genTime = info.genTime;
  res.serialNumber = info.serialNumber;
  res.policy = info.policy;
  res.tsa = info.tsa;

  // 1. what was timestamped
  if (token.eContentType !== OID.tstInfo) add({ code: 'TS_CONTENT_TYPE', message: `encapsulated content is ${token.eContentType}, not TSTInfo` });
  if (info.hashOid !== OID.sha256) add({ code: 'TS_IMPRINT_ALGORITHM', message: `message imprint uses ${info.hashAlgorithm}, expected sha256` });
  else if (!Buffer.from(info.hashedMessage, 'hex').equals(want)) add({ code: 'TS_IMPRINT_MISMATCH', message: 'the timestamp is for a different digest than this checkpoint' });
  if (wantNonce !== null) {
    if (info.nonce === null) add({ code: 'TS_NONCE_MISSING', message: 'the token carries no nonce' });
    else if (info.nonce !== wantNonce) add({ code: 'TS_NONCE_MISMATCH', message: 'the token nonce differs from the request nonce' });
  }

  // 2. who signed it
  if (token.signerInfos.length !== 1) {
    add({ code: 'TS_SIGNER_COUNT', message: `expected exactly one SignerInfo, found ${token.signerInfos.length}` });
    return;
  }
  const si = token.signerInfos[0];
  const digestHash = HASH_BY_OID[si.digestAlgorithm.oid];
  if (!digestHash) return add({ code: 'TS_UNSUPPORTED_ALGORITHM', message: `unsupported signer digest algorithm ${si.digestAlgorithm.oid}` });
  if (digestHash === 'sha1') return add({ code: 'TS_WEAK_ALGORITHM', message: 'the signer digest is SHA-1, which is not accepted' });
  checkNoParams(si.digestAlgorithm, 'the signer digest algorithm');
  if (si.signatureAlgorithm.oid !== OID.rsaPss) checkNoParams(si.signatureAlgorithm, 'the signature algorithm');
  if (!si.signedAttrs) return add({ code: 'TS_NO_SIGNED_ATTRS', message: 'SignerInfo has no signed attributes (RFC 3161 requires them)' });
  const ct = si.signedAttrs.get(OID.contentType);
  if (!ct || ct.length !== 1 || decodeOid(ct[0]) !== OID.tstInfo) add({ code: 'TS_SIGNED_ATTR', message: 'signed contentType attribute is missing or is not TSTInfo' });
  const md = si.signedAttrs.get(OID.messageDigest);
  if (!md || md.length !== 1) {
    add({ code: 'TS_SIGNED_ATTR', message: 'signed messageDigest attribute is missing' });
  } else if (!decodeOctets(md[0], 'messageDigest').equals(nodeCrypto.createHash(digestHash).update(token.eContent).digest())) {
    add({ code: 'TS_MESSAGE_DIGEST', message: 'messageDigest does not match the TSTInfo: the timestamp content was altered' });
  }

  // signer certificate: embedded ones first, then any trustedCerts (a TSA cert pinned directly may not be embedded)
  const embedded = token.certificates.map((der) => ({ der, x: x509(der, 'a certificate in the token'), info: decodeCertificate(der) }));
  const candidates = [...embedded, ...trusted.map((x) => ({ der: x.raw, x, info: decodeCertificate(x.raw) }))];
  let signer = candidates.find((c) => sidMatches(si.sid, c.info));
  if (signer) {
    const bad = checkSignature(si, digestHash, signer.x);
    if (bad) add(bad);
  } else {
    let lastBad = null;
    for (const c of candidates) {
      lastBad = checkSignature(si, digestHash, c.x);
      if (!lastBad) { signer = c; break; }
    }
    if (!signer) return add({ code: 'TS_SIGNER_CERT_MISSING', message: lastBad && lastBad.code !== 'TS_SIGNATURE_INVALID' ? lastBad.message : 'no available certificate matches the signer (request with certReq, or pass the TSA certificate)' });
    add({ warning: true, code: 'TS_SID_MISMATCH', message: 'the signer identifier matches no certificate; a certificate was found by trying each key' });
  }

  const signerX = signer.x;
  const ess = checkEssCertId(si.signedAttrs, signer.der);
  if (ess) add(ess);
  for (const x of checkEku(signer.info)) add(x);
  const genMs = Date.parse(info.genTime);
  if (!validAt(signerX, genMs)) add({ code: 'TS_CERT_EXPIRED', message: `the signer certificate was not valid at genTime ${info.genTime}` });

  // 3. chain trust: only when the caller gave trust anchors; never claimed otherwise
  if (trusted.length === 0) {
    add({ warning: true, code: 'TS_UNTRUSTED_CHAIN', message: 'the TSA certificate chain was NOT checked (no trusted CA given). Pass the TSA CA certificate (--ca), or check with `openssl ts -verify -digest <hex> -in <file.tsr> -CAfile <tsa-ca.pem>`.' });
    return;
  }
  const chainErr = checkChain(signerX, embedded.map((c) => c.x), trusted, genMs);
  if (chainErr) add(chainErr);
  else res.chainTrusted = true;
}

/** Walks signer -> embedded intermediates -> a trusted cert. Returns null when trusted, otherwise { code, message }. */
function checkChain(signerX, embeddedXs, trusted, genMs) {
  let cur = signerX;
  const seen = new Set([cur.fingerprint256]);
  for (let depth = 0; depth < MAX_CHAIN_DEPTH; depth++) {
    if (trusted.some((t) => t.fingerprint256 === cur.fingerprint256)) return null; // pinned directly
    const issuers = trusted.filter((t) => issuedBy(cur, t));
    if (issuers.some((t) => t.ca && validAt(t, genMs))) return null; // try every anchor before giving up
    if (issuers.length) {
      return issuers.some((t) => t.ca)
        ? { code: 'TS_CHAIN_EXPIRED', message: 'the trusted CA certificate was not valid at genTime' }
        : { code: 'TS_CHAIN_NOT_CA', message: 'the trusted certificate that issued the chain is not a CA certificate' };
    }
    const next = embeddedXs.find((c) => !seen.has(c.fingerprint256) && issuedBy(cur, c));
    if (!next) break;
    if (!next.ca) return { code: 'TS_CHAIN_NOT_CA', message: 'an intermediate certificate in the token is not a CA certificate' };
    if (!validAt(next, genMs)) return { code: 'TS_CHAIN_EXPIRED', message: 'an intermediate certificate was not valid at genTime' };
    seen.add(next.fingerprint256);
    cur = next;
  }
  return { code: 'TS_CHAIN_UNTRUSTED', message: 'the TSA certificate does not chain to any of the trusted certificates' };
}

// ------------------------------------------------------------------ network

/** Reads a fetch response body, stopping once it passes max bytes (a reply with no content-length is still bounded). */
async function readCapped(res, max) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > max) throw fail('TS_MALFORMED', `TSA reply too large (${buf.length} bytes)`);
    return buf;
  }
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > max) {
      try { await reader.cancel(); } catch { /* ignore */ }
      throw fail('TS_MALFORMED', `TSA reply too large (over ${max} bytes)`);
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks);
}

/**
 * requestTimestamp(digest, { url, timeoutMs, fetch, nonce, certReq }) -> Promise<{ response, token, request, nonce, digest,
 *   genTime, serialNumber, policy, tsa, url }>
 * POSTs a TimeStampReq (application/timestamp-query) and checks that the reply is granted and is for this digest and nonce.
 * response is the raw TimeStampResp DER to store. Only the digest and a random nonce are sent. The TSA signature and chain
 * are not checked here; run verifyTimestamp on the stored response.
 * Errors (with code): TSA_BAD_URL, TSA_UNREACHABLE, TSA_HTTP, TSA_REJECTED, TS_MALFORMED, TS_IMPRINT_MISMATCH, TS_NONCE_MISMATCH.
 */
async function requestTimestamp(digest, { url = DEFAULT_TSA_URL, timeoutMs = DEFAULT_TIMEOUT_MS, fetch = globalThis.fetch, nonce, certReq = true } = {}) {
  const d = toDigest(digest);
  let u;
  try {
    u = new URL(url);
  } catch {
    throw fail('TSA_BAD_URL', `TSA url is not valid: ${url}`);
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') throw fail('TSA_BAD_URL', 'TSA url must be http:// or https://');
  if (typeof fetch !== 'function') throw fail('TSA_UNREACHABLE', 'no fetch implementation available (Node 20+ has a global fetch)');
  const n = nonce === undefined ? nodeCrypto.randomBytes(8) : nonce;
  const request = buildTimestampRequest(d, { nonce: n, certReq });
  const sentNonce = normalizeNonce(n);
  let res;
  let body;
  try {
    res = await fetch(u.href, {
      method: 'POST',
      headers: { 'content-type': 'application/timestamp-query', accept: 'application/timestamp-reply' },
      body: request,
      signal: AbortSignal.timeout(timeoutMs),
    });
    const len = Number(res.headers && typeof res.headers.get === 'function' ? res.headers.get('content-length') : NaN);
    if (len > MAX_DER_BYTES) throw fail('TS_MALFORMED', `TSA reply too large (${len} bytes)`);
    body = await readCapped(res, MAX_DER_BYTES);
  } catch (e) {
    if (e && e.code === 'TS_MALFORMED') throw e;
    throw fail('TSA_UNREACHABLE', `request to ${u.origin} failed: ${(e && e.cause && e.cause.code) || (e && e.name) || e}`);
  }
  if (!res.ok) throw fail('TSA_HTTP', `TSA responded ${res.status}`);
  const parsed = parseTimestampResponse(body);
  const t = parsed.tstInfo;
  if (t.hashAlgorithm !== 'sha256' || t.hashedMessage !== d.toString('hex')) throw fail('TS_IMPRINT_MISMATCH', 'the TSA timestamped a different digest than requested');
  if (t.nonce !== sentNonce) throw fail('TS_NONCE_MISMATCH', 'the TSA reply does not carry the request nonce');
  return {
    response: body, token: parsed.token, request, nonce: sentNonce, digest: d.toString('hex'),
    genTime: t.genTime, serialNumber: t.serialNumber, policy: t.policy, tsa: t.tsa, url: u.href,
  };
}

module.exports = {
  DEFAULT_TSA_URL,
  OID,
  checkpointDigest,
  buildTimestampRequest,
  parseTimestampRequest,
  requestTimestamp,
  parseTimestampResponse,
  verifyTimestamp,
  // minimal DER helpers, exported for tests and tools; not a general ASN.1 library
  der: { tlv, encSequence, encSetOf, encInteger, encOid, encNull, encBoolean, encOctetString, encGeneralizedTime, parseDer, children, content, encoded, decodeOid },
};

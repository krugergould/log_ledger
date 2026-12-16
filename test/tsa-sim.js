'use strict';
// Test-only RFC 3161 TSA simulator: makes a throwaway self-signed timeStamping certificate and signs TSTInfo tokens with
// it, so tests can cover algorithms and failure cases without a network or a private key in the repository.
// Not a real TSA. Never use it outside tests.

const nodeCrypto = require('node:crypto');
const http = require('node:http');
const { OID, parseTimestampRequest, der } = require('../src/timestamp');

const { tlv, encSequence, encSetOf, encInteger, encOid, encNull, encBoolean, encOctetString, encGeneralizedTime } = der;

const utf8 = (s) => tlv(0x0c, Buffer.from(s, 'utf8'));
const ctx = (n, ...parts) => tlv(0xa0 + n, ...parts);
const bitString = (b) => tlv(0x03, Buffer.from([0]), b);
const name = (cn) => encSequence(encSetOf(encSequence(encOid('2.5.4.3'), utf8(cn))));

function utcTime(ms) {
  const s = new Date(ms).toISOString(); // YYYY-MM-DDTHH:MM:SS
  return tlv(0x17, Buffer.from(`${s.slice(2, 4)}${s.slice(5, 7)}${s.slice(8, 10)}${s.slice(11, 13)}${s.slice(14, 16)}${s.slice(17, 19)}Z`, 'latin1'));
}

function keyPair(alg) {
  if (alg === 'ec') return nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  if (alg === 'ed25519') return nodeCrypto.generateKeyPairSync('ed25519');
  return nodeCrypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
}

function certSigAlg(alg) {
  if (alg === 'ec') return encSequence(encOid('1.2.840.10045.4.3.2'));
  if (alg === 'ed25519') return encSequence(encOid(OID.ed25519));
  return encSequence(encOid('1.2.840.113549.1.1.11'), encNull());
}

function certSign(alg, key, data) {
  return alg === 'ed25519' ? nodeCrypto.sign(null, data, key) : nodeCrypto.sign('sha256', data, key);
}

/**
 * new TsaSim({ alg: 'rsa' | 'pss' | 'ec' | 'ed25519', eku = true, notBefore, notAfter })
 * 'pss' uses an ordinary RSA key and signs tokens with RSASSA-PSS (SHA-256, MGF1-SHA-256, salt 32).
 */
class TsaSim {
  constructor({ alg = 'rsa', eku = true, notBefore = Date.now() - 86400000, notAfter = Date.now() + 365 * 86400000 } = {}) {
    this.alg = alg;
    const keyAlg = alg === 'pss' ? 'rsa' : alg;
    const { privateKey, publicKey } = keyPair(keyAlg);
    this.privateKey = privateKey;
    this.serial = nodeCrypto.randomBytes(8);
    this.serial[0] &= 0x7f;
    this.issuer = name(`Tallyseal Sim TSA ${alg}`);
    const exts = [];
    if (eku) exts.push(encSequence(encOid('2.5.29.37'), encBoolean(true), encOctetString(encSequence(encOid(OID.timeStamping)))));
    const tbs = encSequence(
      ctx(0, encInteger(2)), encInteger(this.serial), certSigAlg(keyAlg), this.issuer,
      encSequence(utcTime(notBefore), utcTime(notAfter)), this.issuer, publicKey.export({ type: 'spki', format: 'der' }),
      ...(exts.length ? [ctx(3, encSequence(...exts))] : []),
    );
    this.certDer = encSequence(tbs, certSigAlg(keyAlg), bitString(certSign(keyAlg, privateKey, tbs)));
    this.certPem = `-----BEGIN CERTIFICATE-----\n${this.certDer.toString('base64').replace(/(.{64})/g, '$1\n')}\n-----END CERTIFICATE-----\n`;
    this._next = 1;
  }

  /**
   * token({ digest, nonce, genTime, imprintOid, tamper }) -> TimeStampResp DER.
   * tamper: 'messageDigest' (wrong messageDigest attr), 'essCert' (ESS attr names another cert), 'noEss'
   */
  response({ digest, nonce, genTime = Date.now(), imprintOid = OID.sha256, tamper, includeCert = true } = {}) {
    const ed = this.alg === 'ed25519';
    const digestOid = ed ? OID.sha512 : OID.sha256;
    const digestName = ed ? 'sha512' : 'sha256';
    const tst = encSequence(
      encInteger(1), encOid('1.3.6.1.4.1.99999.2.1'), encSequence(encSequence(encOid(imprintOid), encNull()), encOctetString(digest)),
      encInteger(this._next++), encGeneralizedTime(genTime), ...(nonce ? [encInteger(Buffer.from(nonce.length % 2 ? `0${nonce}` : nonce, 'hex'))] : []),
    );
    let md = nodeCrypto.createHash(digestName).update(tst).digest();
    if (tamper === 'messageDigest') md = nodeCrypto.createHash(digestName).update('something else').digest();
    const certHash = nodeCrypto.createHash('sha256').update(tamper === 'essCert' ? Buffer.from('another certificate') : this.certDer).digest();
    const attr = (oid, value) => encSequence(encOid(oid), encSetOf(value));
    const attrs = [attr(OID.contentType, encOid(OID.tstInfo)), attr(OID.messageDigest, encOctetString(md))];
    if (tamper !== 'noEss') attrs.push(attr(OID.signingCertificateV2, encSequence(encSequence(encSequence(encOctetString(certHash))))));
    const signedAttrs = encSetOf(...attrs);
    let sigAlg;
    let sig;
    if (this.alg === 'ed25519') {
      sigAlg = encSequence(encOid(OID.ed25519));
      sig = nodeCrypto.sign(null, signedAttrs, this.privateKey);
    } else if (this.alg === 'ec') {
      sigAlg = encSequence(encOid('1.2.840.10045.4.3.2'));
      sig = nodeCrypto.sign('sha256', signedAttrs, this.privateKey);
    } else if (this.alg === 'pss') {
      const sha256 = encSequence(encOid(OID.sha256));
      sigAlg = encSequence(encOid(OID.rsaPss), encSequence(ctx(0, sha256), ctx(1, encSequence(encOid(OID.mgf1), sha256)), ctx(2, encInteger(32))));
      sig = nodeCrypto.sign('sha256', signedAttrs, { key: this.privateKey, padding: nodeCrypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 });
    } else {
      sigAlg = encSequence(encOid('1.2.840.113549.1.1.11'), encNull());
      sig = nodeCrypto.sign('sha256', signedAttrs, this.privateKey);
    }
    const implicitAttrs = Buffer.from(signedAttrs);
    implicitAttrs[0] = 0xa0;
    const signerInfo = encSequence(
      encInteger(1), encSequence(this.issuer, encInteger(this.serial)), encSequence(encOid(digestOid), encNull()),
      implicitAttrs, sigAlg, encOctetString(sig),
    );
    const signedData = encSequence(
      encInteger(3), encSetOf(encSequence(encOid(digestOid), encNull())),
      encSequence(encOid(OID.tstInfo), ctx(0, encOctetString(tst))),
      ...(includeCert ? [ctx(0, this.certDer)] : []),
      encSetOf(signerInfo),
    );
    const token = encSequence(encOid(OID.signedData), ctx(0, signedData));
    return encSequence(encSequence(encInteger(0)), token);
  }

  /** A rejection: status 2 with a status string and failInfo badAlg. */
  static rejection(text = 'unsupported algorithm') {
    return encSequence(encSequence(encInteger(2), encSequence(utf8(text)), tlv(0x03, Buffer.from([0x07, 0x80]))));
  }

  /** Starts a loopback HTTP TSA. Returns { url, close, requests }. */
  listen() {
    const requests = [];
    const server = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        try {
          const r = parseTimestampRequest(Buffer.concat(chunks));
          requests.push({ contentType: req.headers['content-type'], request: r });
          const body = this.response({ digest: r.digest, nonce: r.nonce });
          res.writeHead(200, { 'content-type': 'application/timestamp-reply', 'content-length': body.length });
          res.end(body);
        } catch (e) {
          res.writeHead(400);
          res.end(String(e.message));
        }
      });
    });
    return new Promise((resolve) => {
      server.listen(0, '127.0.0.1', () => {
        resolve({ url: `http://127.0.0.1:${server.address().port}/tsr`, requests, close: () => new Promise((r) => server.close(r)) });
      });
    });
  }
}

module.exports = { TsaSim };

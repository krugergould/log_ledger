'use strict';
// Clearstamp for AI agents: record each action an AI agent takes as a signed ledger entry, keep private content OFF the
// ledger (keyed commitments only), and export an evidence pack that an auditor can verify offline.
//
// Nothing here adds new cryptography. It composes the ledger's existing primitives (Ed25519 entries, Merkle-sealed,
// hash-chained blocks) with HMAC-SHA256 commitments from node:crypto.

const nodeCrypto = require('node:crypto');
const { canonicalize } = require('./canonical');
const { signEntry, verifyEntry, entryHash, entryLeaf, publicKeyOf } = require('./crypto');
const { merkleRoot } = require('./merkle');
const { computeBlockHash, parseTs } = require('./block');
const { Ledger } = require('./ledger');

const SCHEMA_VERSION = 1;
const PACK_FORMAT = 'clearstamp.evidence-pack';
const LEGACY_PACK_FORMATS = ['tallyseal.evidence-pack']; // packs made before the rename still verify
const PACK_VERSION = 1;
const HEX64 = /^[0-9a-f]{64}$/;
const HEX32 = /^[0-9a-f]{32}$/;

/** Ledger entry types used for agent events. */
const AGENT_EVENT_TYPES = Object.freeze([
  'agent.session_start', // an agent run begins (who it acts for, which model and config)
  'agent.model_call', // a call to a model (prompt and response kept off-ledger as commitments)
  'agent.tool_call', // the agent asks to use a tool (params as a commitment)
  'agent.tool_result', // what the tool returned, or its error
  'agent.policy_decision', // a guardrail or policy allowed or denied an action
  'agent.approval', // a human approved or rejected an action
  'agent.override', // a human changed or stopped what the agent was doing
  'agent.error', // an error outside a tool call
  'agent.session_end', // the run finished
]);

const OUTCOMES = Object.freeze(['ok', 'error', 'denied', 'allowed', 'approved', 'rejected', 'cancelled']);
const COMMIT_FIELDS = ['input', 'output', 'params'];
const STRING_FIELDS = { session: 128, agentId: 128, principal: 256, tool: 128, action: 128, target: 512, decision: 512, approver: 256, error: 512, configVersion: 128, parent: 128 };
const DATA_KEYS = ['v', 'seq', 'prev', 'outcome', 'model', 'meta', ...COMMIT_FIELDS, ...Object.keys(STRING_FIELDS)];
const MODEL_KEYS = ['provider', 'name', 'version'];
const COMMIT_KEYS = ['alg', 'keyId', 'salt', 'c'];
const MAX_META_BYTES = 2048;

function fail(code, message) {
  const e = new Error(message);
  e.code = code;
  return e;
}

// ------------------------------------------------------------------ commitments

function checkCommitKey(key) {
  if (!Buffer.isBuffer(key) || key.length < 32) throw new TypeError('commit key must be a Buffer of at least 32 bytes');
}

/**
 * commit(value, key, keyId) -> { alg: 'hmac-sha256', keyId, salt, c }
 * A keyed, salted fingerprint of any JSON value. It reveals nothing about the value without the key, the random salt stops
 * two equal values from being linked, and destroying the key ("crypto-shredding") makes the commitment meaningless while
 * the ledger entry that holds it stays verifiable. Keep the value itself in your own systems, not on the ledger.
 */
/**
 * toJsonSafe(value) -> plain JSON. Dates become ISO strings, Buffers and class instances become their JSON form, undefined
 * becomes null and BigInt becomes a string, so committing to whatever a tool returns never throws after the tool has run.
 */
function toJsonSafe(value) {
  if (value === undefined) return null;
  const text = JSON.stringify(value, (k, v) => (typeof v === 'bigint' ? v.toString() : v));
  return text === undefined ? null : JSON.parse(text);
}

function commit(value, key, keyId) {
  checkCommitKey(key);
  if (typeof keyId !== 'string' || keyId.length === 0 || keyId.length > 128) throw new TypeError('keyId must be a string of 1..128 chars');
  if (value === undefined) throw new TypeError('cannot commit to undefined');
  const salt = nodeCrypto.randomBytes(16).toString('hex');
  const c = nodeCrypto.createHmac('sha256', key).update(canonicalize({ salt, value })).digest('hex');
  return { alg: 'hmac-sha256', keyId, salt, c };
}

/** verifyCommitment(commitment, value, key) -> boolean. Never throws. Constant-time compare. */
function verifyCommitment(commitment, value, key) {
  try {
    if (!isCommitment(commitment)) return false;
    checkCommitKey(key);
    const c = nodeCrypto.createHmac('sha256', key).update(canonicalize({ salt: commitment.salt, value })).digest();
    return nodeCrypto.timingSafeEqual(c, Buffer.from(commitment.c, 'hex'));
  } catch {
    return false;
  }
}

function isCommitment(x) {
  return !!x && typeof x === 'object' && !Array.isArray(x) && Object.keys(x).length === COMMIT_KEYS.length
    && COMMIT_KEYS.every((k) => Object.prototype.hasOwnProperty.call(x, k))
    && x.alg === 'hmac-sha256' && typeof x.keyId === 'string' && x.keyId.length > 0 && x.keyId.length <= 128
    && typeof x.salt === 'string' && HEX32.test(x.salt) && typeof x.c === 'string' && HEX64.test(x.c);
}

// ------------------------------------------------------------------ event schema

/**
 * validateAgentEvent(type, data) -> string[] (empty when valid).
 * data (payload.data of an agent entry), schema v1:
 *   { v: 1, session, seq, agentId, prev?, outcome?, model?: { provider, name, version? }, principal?, tool?, action?, target?,
 *     decision?, approver?, error?, configVersion?, parent?, input?, output?, params?, meta? }
 * prev is the entryHash of the previous event in the same session (absent only on seq 0), so a missing, reordered or
 * swapped event inside a session is visible even before anyone checks the block chain.
 */
function validateAgentEvent(type, data) {
  const errs = [];
  if (!AGENT_EVENT_TYPES.includes(type)) errs.push(`unknown agent event type ${JSON.stringify(type)}`);
  if (!data || typeof data !== 'object' || Array.isArray(data)) return [...errs, 'data must be an object'];
  for (const k of Object.keys(data)) if (!DATA_KEYS.includes(k)) errs.push(`unknown field ${JSON.stringify(k)}`);
  if (data.v !== SCHEMA_VERSION) errs.push(`v must be ${SCHEMA_VERSION}`);
  if (!Number.isSafeInteger(data.seq) || data.seq < 0) errs.push('seq must be a non-negative integer');
  for (const [k, max] of Object.entries(STRING_FIELDS)) {
    if (data[k] === undefined) continue;
    if (typeof data[k] !== 'string' || data[k].length === 0 || data[k].length > max) errs.push(`${k} must be a string of 1..${max} chars`);
  }
  if (typeof data.session !== 'string') errs.push('session is required');
  if (typeof data.agentId !== 'string') errs.push('agentId is required');
  if (data.seq === 0 && data.prev !== undefined) errs.push('prev must be absent on seq 0');
  if (Number.isSafeInteger(data.seq) && data.seq > 0 && !(typeof data.prev === 'string' && HEX64.test(data.prev))) errs.push('prev (entryHash of the previous event) is required when seq > 0');
  if (data.outcome !== undefined && !OUTCOMES.includes(data.outcome)) errs.push(`outcome must be one of ${OUTCOMES.join(', ')}`);
  if (data.model !== undefined) {
    const m = data.model;
    if (!m || typeof m !== 'object' || Array.isArray(m)) errs.push('model must be an object');
    else {
      for (const k of Object.keys(m)) if (!MODEL_KEYS.includes(k)) errs.push(`model: unknown field ${JSON.stringify(k)}`);
      for (const k of MODEL_KEYS) {
        if (m[k] === undefined && k === 'version') continue;
        if (typeof m[k] !== 'string' || m[k].length === 0 || m[k].length > 128) errs.push(`model.${k} must be a string of 1..128 chars`);
      }
    }
  }
  for (const k of COMMIT_FIELDS) if (data[k] !== undefined && !isCommitment(data[k])) errs.push(`${k} must be a commitment { alg, keyId, salt, c }`);
  if (data.meta !== undefined) {
    if (!data.meta || typeof data.meta !== 'object' || Array.isArray(data.meta)) errs.push('meta must be an object');
    else if (Buffer.byteLength(canonicalize(data.meta)) > MAX_META_BYTES) errs.push(`meta must be at most ${MAX_META_BYTES} bytes`);
  }
  if (type === 'agent.tool_call' || type === 'agent.tool_result') if (typeof data.tool !== 'string') errs.push(`${type} needs tool`);
  if (type === 'agent.tool_result' && !['ok', 'error', 'denied'].includes(data.outcome)) errs.push('agent.tool_result needs outcome ok, error or denied');
  if (type === 'agent.approval' && (typeof data.approver !== 'string' || !['approved', 'rejected'].includes(data.outcome))) errs.push('agent.approval needs approver and outcome approved or rejected');
  if (type === 'agent.override' && typeof data.approver !== 'string') errs.push('agent.override needs approver (who overrode)');
  if (type === 'agent.policy_decision' && !['allowed', 'denied'].includes(data.outcome)) errs.push('agent.policy_decision needs outcome allowed or denied');
  if (type === 'agent.model_call' && data.model === undefined) errs.push('agent.model_call needs model');
  return errs;
}

// ------------------------------------------------------------------ recorder

const isDuplicate = (e) => !!e && (e.code === 'DUPLICATE_ID' || e.serverCode === 'duplicate_id');
/** True when the ledger certainly did not store the entry: a 4xx answer (other than timeout or rate limit), or an in-process
 * Ledger refusal (it throws with a code and no status). Timeouts, network errors and 5xx answers leave the outcome unknown. */
function isDefiniteRefusal(e) {
  if (!e) return false;
  if (Number.isInteger(e.status)) return e.status >= 400 && e.status < 500 && e.status !== 408 && e.status !== 429;
  return typeof e.code === 'string' && e.code !== 'SUBMIT_TIMEOUT' && e.code !== 'SUBMIT_NETWORK' && !/^E[A-Z]+$/.test(e.code); // ECONNRESET etc.
}

/**
 * new AgentRecorder({ privateKey, ledgerId, submit | ledger, agentId, session?, commitKey, commitKeyId, model?, principal?,
 *                     configVersion?, clock? })
 * Turns agent events into signed ledger entries and submits them in order.
 *   ledger: an in-process Ledger (entries are appended to it), or
 *   submit: async (entry) => any, e.g. httpSubmitter(url) to POST to a running `clearstamp serve`.
 * Content (prompts, tool params, outputs) is never sent: only commitments made with commitKey, which stays with you.
 */
class AgentRecorder {
  constructor(opts = {}) {
    const { privateKey, ledgerId, submit, ledger, agentId, session, commitKey, commitKeyId, model, principal, configVersion, clock } = opts;
    if (!privateKey) throw new TypeError('privateKey is required');
    if (!ledger === !submit) throw new TypeError('give exactly one of ledger or submit');
    this._ledgerId = ledger ? ledger.id : ledgerId;
    if (typeof this._ledgerId !== 'string' || !HEX64.test(this._ledgerId)) throw new TypeError('ledgerId must be the 64-hex ledger id (GET /checkpoint -> ledger)');
    checkCommitKey(commitKey);
    if (typeof agentId !== 'string' || agentId.length === 0) throw new TypeError('agentId is required');
    this._key = privateKey;
    this._actor = publicKeyOf(privateKey);
    this._submit = ledger ? async (e) => ledger.append(e) : submit;
    this._commitKey = commitKey;
    this._commitKeyId = commitKeyId || 'default';
    this._clock = typeof clock === 'function' ? clock : Date.now;
    this.agentId = agentId;
    this.session = session || nodeCrypto.randomUUID();
    this.model = model;
    this.principal = principal;
    this.configVersion = configVersion;
    this._seq = 0;
    this._prev = undefined;
    this._queue = Promise.resolve(); // events are signed and submitted strictly in order
    this._started = false;
    this._retries = Number.isSafeInteger(opts.retries) && opts.retries >= 0 ? opts.retries : 2;
    this._onLogError = typeof opts.onLogError === 'function' ? opts.onLogError : null;
    this.halted = null; // set to the error once a submit failed in a way that leaves the ledger state unknown
    this.logFailures = []; // errors from recording a tool's result after the tool had already run
  }

  get actor() { return this._actor; }
  get seq() { return this._seq; }

  /** commit to a value with this recorder's key (for content you store yourself). Normalised with toJsonSafe first. */
  commit(value) { return commit(toJsonSafe(value), this._commitKey, this._commitKeyId); }

  /**
   * Submits one signed entry, retrying the SAME entry (same id) on failure. If a retry is refused as a duplicate id, the
   * earlier attempt reached the ledger, so it counts as success. If every attempt fails, the recorder halts: the server may
   * or may not hold the entry, and writing the next event into the same seq slot would corrupt the session.
   */
  async _submitOnce(entry) {
    let lastErr;
    for (let attempt = 0; attempt <= this._retries; attempt++) {
      try {
        await this._submit(entry);
        return;
      } catch (e) {
        if (attempt > 0 && isDuplicate(e)) return; // an earlier attempt landed
        lastErr = e;
        if (isDefiniteRefusal(e)) throw e; // nothing was stored, so the slot can be reused
      }
    }
    this.halted = lastErr || new Error('submit failed');
    const e = fail('RECORDER_HALTED', `could not confirm that event seq ${this._seq} reached the ledger; the recorder is halted to keep the session consistent (${lastErr && lastErr.message})`);
    e.cause = lastErr;
    throw e;
  }

  /**
   * record(type, fields?, content?) -> Promise<signed entry>
   * fields: plain schema fields (tool, action, target, outcome, decision, approver, error, parent, meta, model ...).
   * content: { input?, output?, params? } raw values; each is replaced by a commitment before signing.
   */
  record(type, fields = {}, content = {}) {
    const run = async () => {
      if (this.halted) throw fail('RECORDER_HALTED', `recorder is halted after an unconfirmed submit: ${this.halted.message}`);
      const data = { v: SCHEMA_VERSION, session: this.session, seq: this._seq, agentId: this.agentId };
      if (this._prev) data.prev = this._prev;
      for (const [k, v] of Object.entries(fields)) if (v !== undefined) data[k] = v;
      for (const k of COMMIT_FIELDS) if (content[k] !== undefined) data[k] = this.commit(content[k]);
      const errs = validateAgentEvent(type, data);
      if (errs.length) throw fail('AGENT_EVENT_INVALID', `agent event rejected: ${errs.join('; ')}`);
      const entry = signEntry({
        id: nodeCrypto.randomUUID(), ledger: this._ledgerId, actor: this._actor, ts: new Date(this._clock()).toISOString(), type, payload: { enc: false, data },
      }, this._key);
      await this._submitOnce(entry);
      this._prev = entryHash(entry);
      this._seq += 1;
      return entry;
    };
    const p = this._queue.then(run);
    this._queue = p.catch(() => {}); // a failed event does not advance seq/prev, so the next one reuses its slot
    return p;
  }

  /** Records agent.session_start once (called automatically by the helpers below). */
  async start(extra = {}) {
    if (this._started) return this._started;
    this._started = this.record('agent.session_start', { principal: this.principal, model: this.model, configVersion: this.configVersion, ...extra });
    this._started.catch(() => { this._started = false; }); // retried by the next event, so seq 0 is always session_start
    return this._started;
  }

  async end(outcome = 'ok', extra = {}) {
    await this.start();
    return this.record('agent.session_end', { outcome, ...extra });
  }

  /** Records a model call. prompt and response are committed, never stored. */
  async modelCall({ prompt, response, model = this.model, outcome = 'ok', meta } = {}) {
    await this.start();
    return this.record('agent.model_call', { model, outcome, meta }, { input: prompt, output: response });
  }

  async policyDecision({ action, tool, decision, allowed, meta } = {}) {
    await this.start();
    return this.record('agent.policy_decision', { action, tool, decision, outcome: allowed ? 'allowed' : 'denied', meta });
  }

  async approval({ approver, approved, action, tool, decision, parent } = {}) {
    await this.start();
    return this.record('agent.approval', { approver, action, tool, decision, parent, outcome: approved ? 'approved' : 'rejected' });
  }

  async override({ approver, action, decision, parent } = {}) {
    await this.start();
    return this.record('agent.override', { approver, action, decision, parent, outcome: 'cancelled' });
  }

  /**
   * wrapTool(name, fn, { target?, before? }) -> async (...args) => result
   * Logs agent.tool_call (params committed) before fn runs, and agent.tool_result (output or error committed) after.
   * before(args) may return { allowed: false, decision } to block the call: a denied policy_decision and a denied
   * tool_result are recorded and fn is never run.
   * isError(result) may return true for a tool that reports failure in its result instead of throwing (an MCP result with
   * isError: true, for example): the result is recorded with outcome error and still returned unchanged.
   */
  wrapTool(name, fn, { target, before, isError } = {}) {
    if (typeof fn !== 'function') throw new TypeError('fn must be a function');
    return async (...args) => {
      await this.start();
      const call = await this.record('agent.tool_call', { tool: name, target }, { params: args });
      if (typeof before === 'function') {
        const verdict = await before(args);
        if (verdict && verdict.allowed === false) {
          await this.record('agent.policy_decision', { tool: name, decision: verdict.decision || 'blocked by policy', outcome: 'denied', parent: call.id });
          await this.record('agent.tool_result', { tool: name, outcome: 'denied', parent: call.id });
          throw fail('TOOL_DENIED', `tool ${name} denied by policy: ${verdict.decision || 'blocked'}`);
        }
      }
      // From here the tool has run (or failed) for real. A logging failure must never replace the tool's own outcome, or a
      // caller could retry a payment that already happened. It is kept in logFailures and passed to onLogError instead.
      const logResult = async (fields, content) => {
        try {
          await this.record('agent.tool_result', fields, content);
        } catch (logErr) {
          this.logFailures.push(logErr);
          if (this._onLogError) { try { this._onLogError(logErr, { tool: name, parent: call.id }); } catch { /* ignore */ } }
        }
      };
      let result;
      try {
        result = await fn(...args);
      } catch (e) {
        const message = String((e && (e.code || e.name)) || 'Error').slice(0, 128);
        await logResult({ tool: name, outcome: 'error', error: message, parent: call.id }, { output: { error: String(e && e.message) } });
        throw e;
      }
      let reportedError = false;
      if (typeof isError === 'function') { try { reportedError = !!isError(result); } catch { reportedError = false; } }
      await logResult(reportedError ? { tool: name, outcome: 'error', error: 'TOOL_REPORTED_ERROR', parent: call.id } : { tool: name, outcome: 'ok', parent: call.id }, { output: result });
      return result;
    };
  }

  /** Resolves once every queued event has been submitted (or failed). */
  flush() { return this._queue; }
}

/** httpSubmitter(serverUrl) -> async (entry) => response JSON. POSTs to a running `clearstamp serve` (POST /entries). */
function httpSubmitter(serverUrl, { timeoutMs = 10000 } = {}) {
  const base = String(serverUrl).replace(/\/+$/, '');
  return async (entry) => {
    let res;
    let text;
    try {
      res = await fetch(`${base}/entries`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(entry), signal: AbortSignal.timeout(timeoutMs) });
      text = await res.text();
    } catch (e) {
      const timedOut = e && (e.name === 'TimeoutError' || e.name === 'AbortError');
      const err = fail(timedOut ? 'SUBMIT_TIMEOUT' : 'SUBMIT_NETWORK', `could not reach the ledger server: ${e && e.message}`);
      err.cause = e;
      throw err;
    }
    let body;
    try { body = JSON.parse(text); } catch { body = { raw: text }; }
    if (!res.ok) {
      const code = body && body.error && typeof body.error === 'object' ? body.error.code : undefined;
      const err = fail('SUBMIT_FAILED', `server refused entry (${res.status}): ${code || text.slice(0, 200)}`);
      err.status = res.status;
      err.serverCode = code;
      throw err;
    }
    return body;
  };
}

// ------------------------------------------------------------------ evidence pack

/** What the evidence can support. Wording is deliberate: it supports evidence for a control; it never certifies compliance. */
const CONTROL_MAPPING = Object.freeze([
  { framework: 'EU AI Act', control: 'Article 12 (record-keeping)', supports: 'automatic, tamper-evident recording of agent events over the period covered' },
  { framework: 'EU AI Act', control: 'Articles 19 and 26(6) (log retention)', supports: 'logs kept and exportable for the retention period you choose (at least 6 months for these articles)' },
  { framework: 'EU AI Act', control: 'Article 26(5) and 14 (human oversight)', supports: 'recorded human approvals and overrides, linked to the actions they cover' },
  { framework: 'SOC 2 (2017 TSC)', control: 'CC7.2 and CC7.3 (monitoring and evaluating events)', supports: 'ordered, signed record of the agent actions the recorder captured, with outcomes, policy denials and errors' },
  { framework: 'SOC 2 (2017 TSC)', control: 'CC8.1 (change management)', supports: 'model and configuration version recorded on each session and model call' },
  { framework: 'ISO/IEC 42001', control: 'Annex A.6.2.8 (event logs)', supports: 'event logging across each agent run (session start, actions and outcomes, session end)' },
  { framework: 'NIST SP 800-53', control: 'AU-9 and AU-9(3) (protection of audit information)', supports: 'cryptographic integrity protection: signed entries, Merkle-sealed hash-chained blocks, offline verification' },
]);

const HEADER_FIELDS = ['index', 'ts', 'prevHash', 'merkleRoot', 'entryCount', 'hash'];

/** Does a sealed entry match a pack filter? (shared by build and verify, so both select exactly the same entries) */
function selectable(e, filter, fromMs, toMs) {
  if (!e || !AGENT_EVENT_TYPES.includes(e.type) || !e.payload || e.payload.enc) return false;
  const d = e.payload.data;
  if (!d || typeof d !== 'object') return false;
  const t = parseTs(e.ts);
  if (!(t >= fromMs && t <= toMs)) return false;
  if (filter.session !== undefined && d.session !== filter.session) return false;
  if (filter.agentId !== undefined && d.agentId !== filter.agentId) return false;
  return true;
}

function filterBounds(filter) {
  const fromMs = filter.from === undefined ? -Infinity : Date.parse(filter.from);
  const toMs = filter.to === undefined ? Infinity : Date.parse(filter.to);
  if (Number.isNaN(fromMs) || Number.isNaN(toMs)) throw new TypeError('from/to must be ISO timestamps');
  return { fromMs, toMs };
}

/**
 * buildEvidencePack({ blocks, checkpoint?, from?, to?, session?, agentId?, complete?, generatedAt? }) -> pack
 * Selects sealed, schema-valid agent entries (optionally by time range, session or agent) and includes an inclusion proof
 * for each, plus the block headers from the oldest selected block up to the checkpoint, so every proof is tied to the
 * checkpoint by the hash chain. checkpoint defaults to the head of `blocks`. Entries that look like agent events but fail
 * the schema are listed in `skipped`, never silently dropped.
 *
 * By default a pack proves INCLUSION (these events are on the ledger, unaltered, in this order within each session), not
 * completeness: whoever builds it could leave events out. With complete: true the pack also carries every entry of every
 * block up to the checkpoint (non-agent entries too), so the verifier can recompute each block and confirm that no matching
 * agent event was left out. Use a dedicated ledger for agent events if the other entries must stay private.
 */
function buildEvidencePack({ blocks, checkpoint, from, to, session, agentId, complete = false, generatedAt } = {}) {
  const r = Ledger.validate(blocks);
  if (!r.valid) throw fail('CHAIN_INVALID', `refusing to build a pack from an invalid chain: ${r.errors[0].code}: ${r.errors[0].message}`);
  const ledger = new Ledger({ blocks });
  if (checkpoint && !(Number.isSafeInteger(checkpoint.index) && checkpoint.index >= 0 && typeof checkpoint.hash === 'string')) throw fail('CHECKPOINT_MALFORMED', 'checkpoint needs an integer index and a hash');
  const cp = checkpoint ? { index: checkpoint.index, hash: checkpoint.hash, ts: checkpoint.ts } : ledger.checkpoint();
  const cpBlock = blocks[cp.index];
  if (!cpBlock || cpBlock.hash !== cp.hash) throw fail('CHECKPOINT_MISMATCH', 'checkpoint does not match this chain');
  const filter = { from, to, session, agentId };
  const { fromMs, toMs } = filterBounds(filter);

  const items = [];
  const skipped = [];
  for (const b of blocks.slice(1, cp.index + 1)) {
    for (const e of b.entries) {
      if (!AGENT_EVENT_TYPES.includes(e.type)) continue;
      const bad = e.payload.enc ? ['encrypted payload'] : validateAgentEvent(e.type, e.payload.data);
      if (bad.length) { skipped.push({ id: e.id, block: b.index, reason: bad.join('; ').slice(0, 500) }); continue; }
      if (selectable(e, filter, fromMs, toMs)) items.push({ entry: e, proof: ledger.proof(e.id) });
    }
  }
  const first = complete ? 0 : (items.length ? Math.min(...items.map((i) => i.proof.header.index)) : cp.index);
  const headers = blocks.slice(first, cp.index + 1).map((b) => ({ index: b.index, ts: b.ts, prevHash: b.prevHash, merkleRoot: b.merkleRoot, entryCount: b.entries.length, hash: b.hash }));
  const pack = {
    format: PACK_FORMAT,
    version: PACK_VERSION,
    generatedAt: generatedAt || new Date().toISOString(),
    ledger: ledger.id,
    checkpoint: cp,
    filter,
    complete: !!complete,
    summary: summarize(items.map((i) => i.entry)),
    controls: CONTROL_MAPPING,
    headers,
    items,
    skipped,
  };
  if (complete) pack.blocks = blocks.slice(1, cp.index + 1).map((b) => ({ index: b.index, entries: b.entries }));
  return pack;
}

function summarize(entries) {
  const byType = {};
  const sessions = new Set();
  const agents = new Set();
  const humans = new Set();
  let denied = 0;
  let errors = 0;
  let first = null;
  let last = null;
  for (const e of entries) {
    const d = (e && e.payload && e.payload.data && typeof e.payload.data === 'object') ? e.payload.data : {};
    byType[e.type] = (byType[e.type] || 0) + 1;
    sessions.add(d.session);
    agents.add(d.agentId);
    if (d.approver) humans.add(d.approver);
    if (d.outcome === 'denied') denied++;
    if (d.outcome === 'error' || e.type === 'agent.error') errors++;
    if (!first || e.ts < first) first = e.ts;
    if (!last || e.ts > last) last = e.ts;
  }
  return { events: entries.length, byType, sessions: sessions.size, agents: [...agents].sort(), humanReviewers: [...humans].sort(), denied, errors, firstEvent: first, lastEvent: last };
}

/**
 * Complete mode: the pack carries every entry of blocks 1..checkpoint and headers from genesis. Recompute every block's
 * Merkle root from those entries, then require that the items are exactly the entries that match the pack's filter.
 */
function checkComplete(pack, headers, byIndex, itemIds, err) {
  let ok = true;
  const bad = (code, message) => { ok = false; err(code, message); };
  if (!headers.length || headers[0].index !== 0 || headers[0].hash !== pack.ledger) { bad('COMPLETE_GENESIS', 'complete pack must start its headers at the genesis block (the ledger id)'); return false; }
  const full = Array.isArray(pack.blocks) ? pack.blocks : [];
  const fullByIndex = new Map(full.map((b) => [b && b.index, b]));
  let filter;
  let bounds;
  try { filter = pack.filter && typeof pack.filter === 'object' ? pack.filter : {}; bounds = filterBounds(filter); } catch { bad('COMPLETE_FILTER', 'pack filter is malformed'); return false; }
  const expected = new Set();
  for (const h of headers) {
    if (h.index === 0) continue;
    const b = fullByIndex.get(h.index);
    if (!b || !Array.isArray(b.entries)) { bad('COMPLETE_BLOCK_MISSING', `complete pack lacks the entries of block ${h.index}`); continue; }
    if (b.entries.length !== h.entryCount || merkleRoot(b.entries.map(entryLeaf)) !== h.merkleRoot) { bad('COMPLETE_BLOCK_MISMATCH', `the entries given for block ${h.index} do not match its header`); continue; }
    for (const e of b.entries) {
      if (!AGENT_EVENT_TYPES.includes(e.type) || e.payload.enc || validateAgentEvent(e.type, e.payload.data).length) continue;
      if (selectable(e, filter, bounds.fromMs, bounds.toMs)) expected.add(e.id);
    }
  }
  for (const id of expected) if (!itemIds.has(id)) bad('COMPLETE_MISSING_ITEM', `event ${id} matches the pack filter but is not in the pack`);
  for (const id of itemIds) if (!expected.has(id)) bad('COMPLETE_EXTRA_ITEM', `event ${id} is in the pack but does not match its filter`);
  return ok;
}

/**
 * verifyEvidencePack(pack, pinnedCheckpoint?) -> { valid, anchored, complete, errors[], warnings[], summary }
 * Offline, no server and no trust in whoever produced the pack. Checks:
 *  - headers hash correctly and chain to each other, ending at pack.checkpoint
 *  - every entry's signature, its ledger id, its agent schema, and that its proof places it in a listed header's block
 *  - sessions: consecutive events link by prev hash and share one signing key (a gap between included events, or a session
 *    with no start or end in the pack, is a warning; a broken link, duplicate seq or change of key is an error)
 *  - complete packs only: every block is recomputed from its entries, and the items must be exactly the matching events
 * complete is true only for a valid complete pack. Otherwise the pack proves inclusion, not that nothing was left out.
 * anchored is true only when pinnedCheckpoint (obtained independently, e.g. published or timestamped) is exactly the pack's
 * checkpoint (same index and hash). Without it, the pack is only shown to be self-consistent: anyone can fabricate one.
 */
function verifyEvidencePack(pack, pinnedCheckpoint) {
  const errors = [];
  const warnings = [];
  const err = (code, message) => errors.push({ code, message });
  try {
    if (!pack || (pack.format !== PACK_FORMAT && !LEGACY_PACK_FORMATS.includes(pack.format)) || pack.version !== PACK_VERSION) {
      err('PACK_FORMAT', `not a ${PACK_FORMAT} v${PACK_VERSION}`);
      return { valid: false, anchored: false, complete: false, errors, warnings };
    }
    const cp = pack.checkpoint;
    if (!cp || !Number.isSafeInteger(cp.index) || typeof cp.hash !== 'string' || !HEX64.test(cp.hash)) err('PACK_CHECKPOINT', 'pack checkpoint is malformed');
    if (typeof pack.ledger !== 'string' || !HEX64.test(pack.ledger)) err('PACK_LEDGER', 'pack ledger id is malformed');
    const headers = Array.isArray(pack.headers) ? pack.headers : [];
    if (headers.length === 0) err('PACK_HEADERS', 'pack has no block headers');
    const byIndex = new Map();
    headers.forEach((h, i) => {
      if (!h || typeof h !== 'object' || Object.keys(h).length !== HEADER_FIELDS.length || !HEADER_FIELDS.every((k) => k in h)) { err('HEADER_MALFORMED', `header ${i} is malformed`); return; }
      if (computeBlockHash(h) !== h.hash) err('HEADER_HASH', `header for block ${h.index} does not hash to its stated hash`);
      if (i > 0) {
        const p = headers[i - 1];
        if (h.index !== p.index + 1) err('HEADER_INDEX', `header ${h.index} does not follow ${p.index}`);
        if (h.prevHash !== p.hash) err('HEADER_CHAIN', `block ${h.index} does not link to block ${p.index}`);
      }
      byIndex.set(h.index, h);
    });
    const last = headers[headers.length - 1];
    if (cp && last && (last.index !== cp.index || last.hash !== cp.hash)) err('HEADER_CHECKPOINT', 'the last header is not the pack checkpoint');

    const items = Array.isArray(pack.items) ? pack.items : [];
    const ids = new Set();
    const sessions = new Map();
    for (const [i, it] of items.entries()) {
      const e = it && it.entry;
      const p = it && it.proof;
      const where = `item ${i}${e && e.id ? ` (${e.id})` : ''}`;
      if (!e || !p) { err('ITEM_MALFORMED', `${where} lacks entry or proof`); continue; }
      if (ids.has(e.id)) err('ITEM_DUPLICATE', `${where} appears twice`);
      ids.add(e.id);
      if (!verifyEntry(e)) err('ENTRY_SIGNATURE', `${where}: signature invalid`);
      if (e.ledger !== pack.ledger) err('ENTRY_LEDGER', `${where}: signed for another ledger`);
      if (!e.payload || e.payload.enc) { err('ENTRY_PAYLOAD', `${where}: not a plaintext agent entry`); continue; }
      const schema = validateAgentEvent(e.type, e.payload.data);
      if (schema.length) err('AGENT_SCHEMA', `${where}: ${schema.join('; ')}`);
      if (p.entryHash !== entryHash(e) || p.sig !== e.sig) err('PROOF_ENTRY', `${where}: proof is for a different entry`);
      if (!Ledger.verifyProof(p)) err('PROOF_INVALID', `${where}: inclusion proof is invalid`);
      const h = p.header && byIndex.get(p.header.index);
      if (!h || h.hash !== p.blockHash) err('PROOF_UNANCHORED', `${where}: proof's block is not in the pack's header chain`);
      const d = e.payload.data;
      if (d && typeof d.session === 'string') {
        if (!sessions.has(d.session)) sessions.set(d.session, []);
        sessions.get(d.session).push({ seq: d.seq, prev: d.prev, hash: entryHash(e), actor: e.actor, id: e.id, type: e.type });
      }
    }
    for (const [s, evs] of sessions) {
      evs.sort((a, b) => a.seq - b.seq);
      if (evs[0].seq !== 0) warnings.push({ code: 'SESSION_PARTIAL_START', message: `session ${s}: events before seq ${evs[0].seq} are outside this pack` });
      else if (evs[0].type !== 'agent.session_start') warnings.push({ code: 'SESSION_NO_START', message: `session ${s}: seq 0 is ${evs[0].type}, not agent.session_start` });
      if (evs[evs.length - 1].type !== 'agent.session_end') warnings.push({ code: 'SESSION_OPEN', message: `session ${s}: no agent.session_end in this pack (still running, cut off, or later events left out)` });
      for (let i = 1; i < evs.length; i++) {
        const a = evs[i - 1];
        const b = evs[i];
        if (b.seq === a.seq) err('SESSION_DUPLICATE_SEQ', `session ${s}: two events with seq ${b.seq}`);
        else if (b.seq !== a.seq + 1) warnings.push({ code: 'SESSION_GAP', message: `session ${s}: seq ${a.seq + 1}..${b.seq - 1} are not in this pack` });
        else if (b.prev !== a.hash) err('SESSION_CHAIN', `session ${s}: seq ${b.seq} does not link to seq ${a.seq}`);
        if (b.actor !== a.actor) err('SESSION_ACTOR_CHANGE', `session ${s}: seq ${b.seq} is signed by a different key than seq ${a.seq}`);
      }
    }
    const recomputed = summarize(items.filter((it) => it && it.entry && it.entry.payload && !it.entry.payload.enc).map((it) => it.entry));
    if (canonicalize(recomputed) !== canonicalize(pack.summary || null)) warnings.push({ code: 'SUMMARY_MISMATCH', message: 'the pack summary does not match its entries; use the recomputed summary' });

    let complete = false;
    if (pack.complete === true) complete = checkComplete(pack, headers, byIndex, ids, err);

    let anchored = false;
    if (pinnedCheckpoint) {
      if (pinnedCheckpoint.ledger !== undefined && pinnedCheckpoint.ledger !== pack.ledger) err('PIN_LEDGER', 'pinned checkpoint is for another ledger');
      else if (cp && pinnedCheckpoint.index === cp.index && pinnedCheckpoint.hash === cp.hash) anchored = true;
      else err('PIN_MISMATCH', 'pinned checkpoint is not the checkpoint this pack is anchored to');
    }
    if (Array.isArray(pack.skipped) && pack.skipped.length) warnings.push({ code: 'SKIPPED_ENTRIES', message: `${pack.skipped.length} agent entr${pack.skipped.length === 1 ? 'y was' : 'ies were'} left out because they fail the agent schema` });
    const valid = errors.length === 0;
    return { valid, anchored: valid && anchored, complete: valid && complete, errors, warnings, summary: recomputed };
  } catch (e) {
    err('VERIFY_FAILED', `verification failed: ${e && e.message}`);
    return { valid: false, anchored: false, complete: false, errors, warnings };
  }
}

/** A short human-readable report for a verified pack (Markdown). */
function renderPackReport(pack, result) {
  const s = result.summary || pack.summary || {};
  const lines = [
    '# Clearstamp agent evidence pack',
    '',
    `- Ledger: \`${pack.ledger}\``,
    `- Checkpoint: block ${pack.checkpoint.index}, \`${pack.checkpoint.hash}\``,
    `- Generated: ${pack.generatedAt}`,
    `- Period: ${s.firstEvent || 'n/a'} to ${s.lastEvent || 'n/a'}`,
    `- Verification: ${result.valid ? 'valid' : 'INVALID'}; ${result.anchored ? 'anchored to the pinned checkpoint' : 'NOT anchored (compare with a checkpoint you obtained independently)'}`,
    `- Filter: ${Object.entries(pack.filter || {}).filter(([, v]) => v !== undefined).map(([k, v]) => `${k} ${v}`).join(', ') || 'none (all agent events up to the checkpoint)'}`,
    `- Completeness: ${result.complete ? 'checked: every matching agent event up to the checkpoint is in this pack' : 'NOT checked: this pack proves the listed events are genuine and unaltered, not that none were left out (build it with --complete to check)'}`,
    '',
    '## Activity',
    '',
    `- Events: ${s.events}, sessions: ${s.sessions}, agents: ${(s.agents || []).join(', ') || 'none'}`,
    `- Human reviewers: ${(s.humanReviewers || []).join(', ') || 'none recorded'}`,
    `- Denied actions: ${s.denied}, errors: ${s.errors}`,
    ...Object.entries(s.byType || {}).map(([t, n]) => `- ${t}: ${n}`),
    '',
    '## Controls this evidence can support',
    '',
    'This pack is evidence. It does not by itself make a system compliant with any law or framework.',
    '',
    ...pack.controls.map((c) => `- **${c.framework}, ${c.control}:** ${c.supports}`),
  ];
  if (result.errors.length) lines.push('', '## Errors', '', ...result.errors.map((e) => `- ${e.code}: ${e.message}`));
  if (result.warnings.length) lines.push('', '## Warnings', '', ...result.warnings.map((w) => `- ${w.code}: ${w.message}`));
  return `${lines.join('\n')}\n`;
}

module.exports = {
  SCHEMA_VERSION, PACK_FORMAT, PACK_VERSION, AGENT_EVENT_TYPES, OUTCOMES, CONTROL_MAPPING,
  commit, verifyCommitment, isCommitment, validateAgentEvent,
  AgentRecorder, httpSubmitter,
  buildEvidencePack, verifyEvidencePack, renderPackReport,
  _internal: { summarize },
};

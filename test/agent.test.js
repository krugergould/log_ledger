'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { randomBytes } = require('node:crypto');
const { Ledger } = require('../src/ledger');
const { generateKeyPair, signEntry } = require('../src/crypto');
const {
  commit, verifyCommitment, validateAgentEvent, AgentRecorder, buildEvidencePack, verifyEvidencePack, renderPackReport, AGENT_EVENT_TYPES,
} = require('../src/agent');

const clone = (x) => JSON.parse(JSON.stringify(x));
const codes = (r) => r.errors.map((e) => e.code);
const wcodes = (r) => r.warnings.map((e) => e.code);

function setup({ session = 'sess-1' } = {}) {
  const ledger = new Ledger();
  const kp = generateKeyPair();
  const commitKey = randomBytes(32);
  const rec = new AgentRecorder({
    ledger, privateKey: kp.privateKey, agentId: 'support-bot', session, commitKey, commitKeyId: 'tenant-a-1',
    model: { provider: 'anthropic', name: 'example-model', version: '2026-12' }, principal: 'user:42', configVersion: 'cfg-7',
  });
  return { ledger, kp, commitKey, rec };
}

async function runAgent(rec) {
  const lookup = rec.wrapTool('crm.lookup', async (id) => ({ id, name: 'Dana', plan: 'pro' }));
  const refund = rec.wrapTool('billing.refund', async () => ({ refunded: true }), { before: ([amount]) => (amount > 100 ? { allowed: false, decision: 'refunds over $100 need a human' } : { allowed: true }) });
  await rec.modelCall({ prompt: 'Customer asks for a refund of $250', response: 'Look up the customer, then refund.' });
  await lookup('cus_1');
  await assert.rejects(refund(250), (e) => e.code === 'TOOL_DENIED');
  await rec.approval({ approver: 'human:ops-lead', approved: true, action: 'refund 250', tool: 'billing.refund' });
  await rec.end('ok');
}

test('commitments: verify with key and value, fail otherwise, and do not link equal values', () => {
  const key = randomBytes(32);
  const a = commit({ email: 'dana@example.com' }, key, 'k1');
  const b = commit({ email: 'dana@example.com' }, key, 'k1');
  assert.notStrictEqual(a.c, b.c, 'salt makes equal values unlinkable');
  assert.ok(verifyCommitment(a, { email: 'dana@example.com' }, key));
  assert.ok(!verifyCommitment(a, { email: 'other@example.com' }, key));
  assert.ok(!verifyCommitment(a, { email: 'dana@example.com' }, randomBytes(32)), 'a destroyed key cannot be replaced');
  assert.ok(!verifyCommitment({ ...a, c: 'zz' }, {}, key));
  assert.throws(() => commit('x', randomBytes(16), 'k1'), TypeError);
});

test('schema: rejects unknown fields, missing prev, bad outcomes and raw content', () => {
  const ok = { v: 1, session: 's', seq: 0, agentId: 'a' };
  assert.deepStrictEqual(validateAgentEvent('agent.session_start', ok), []);
  assert.ok(validateAgentEvent('agent.session_start', { ...ok, prompt: 'raw text' }).some((m) => m.includes('unknown field')));
  assert.ok(validateAgentEvent('agent.error', { ...ok, seq: 1 }).some((m) => m.includes('prev')));
  assert.ok(validateAgentEvent('agent.tool_result', { ...ok, tool: 't', outcome: 'maybe' }).length > 0);
  assert.ok(validateAgentEvent('agent.tool_call', { ...ok, params: 'not a commitment', tool: 't' }).some((m) => m.includes('commitment')));
  assert.ok(validateAgentEvent('not.agent', ok).length > 0);
  assert.ok(validateAgentEvent('agent.model_call', ok).some((m) => m.includes('model')));
});

test('recorder: signs ordered, linked events and never puts raw content on the ledger', async () => {
  const { ledger, rec, commitKey } = setup();
  await runAgent(rec);
  const pending = ledger.pending;
  const types = pending.map((e) => e.type);
  assert.deepStrictEqual(types, [
    'agent.session_start', 'agent.model_call', 'agent.tool_call', 'agent.tool_result',
    'agent.tool_call', 'agent.policy_decision', 'agent.tool_result', 'agent.approval', 'agent.session_end',
  ]);
  pending.forEach((e, i) => assert.strictEqual(e.payload.data.seq, i));
  const text = JSON.stringify(pending);
  for (const secret of ['Dana', 'refund of $250', 'cus_1', '"plan"']) assert.ok(!text.includes(secret), `raw content leaked: ${secret}`);
  const lookupResult = pending[3].payload.data.output;
  assert.ok(verifyCommitment(lookupResult, { id: 'cus_1', name: 'Dana', plan: 'pro' }, commitKey), 'content you kept can be proven to match');
  const denied = pending[6].payload.data;
  assert.strictEqual(denied.outcome, 'denied');
  assert.strictEqual(denied.parent, pending[4].id);
});

test('recorder: tool errors are recorded and rethrown; invalid events are refused without advancing seq', async () => {
  const { ledger, rec } = setup();
  const boom = rec.wrapTool('db.write', async () => { const e = new Error('disk full'); e.code = 'ENOSPC'; throw e; });
  await assert.rejects(boom({ row: 1 }), /disk full/);
  const last = ledger.pending.at(-1);
  assert.strictEqual(last.payload.data.outcome, 'error');
  assert.strictEqual(last.payload.data.error, 'ENOSPC');
  const before = rec.seq;
  await assert.rejects(rec.record('agent.approval', { approver: 'x', outcome: 'ok' }), (e) => e.code === 'AGENT_EVENT_INVALID');
  assert.strictEqual(rec.seq, before);
  await rec.end();
  assert.strictEqual(ledger.pending.at(-1).payload.data.seq, before);
});

test('evidence pack: builds, verifies offline, and anchors only to the exact pinned checkpoint', async () => {
  const { ledger, rec } = setup();
  await runAgent(rec);
  ledger.seal();
  const pinned = { ...ledger.checkpoint(), ledger: ledger.id };
  const pack = buildEvidencePack({ blocks: clone(ledger.blocks) });
  assert.strictEqual(pack.items.length, 9);
  assert.strictEqual(pack.summary.denied, 2); // policy decision + tool result
  assert.deepStrictEqual(pack.summary.humanReviewers, ['human:ops-lead']);

  const self = verifyEvidencePack(pack);
  assert.ok(self.valid, JSON.stringify(self.errors));
  assert.strictEqual(self.anchored, false);
  const anchored = verifyEvidencePack(pack, pinned);
  assert.ok(anchored.valid && anchored.anchored, JSON.stringify(anchored.errors));
  assert.deepStrictEqual(anchored.warnings, []);

  const other = verifyEvidencePack(pack, { ...pinned, hash: 'a'.repeat(64) });
  assert.ok(!other.anchored);
  assert.ok(codes(other).includes('PIN_MISMATCH'));
  assert.match(renderPackReport(pack, anchored), /does not by itself make a system compliant/);
});

test('evidence pack: older blocks are tied to a later checkpoint through the header chain', async () => {
  const { ledger, rec, kp } = setup();
  await runAgent(rec);
  ledger.seal();
  // unrelated, non-agent entry in a later block
  ledger.append(signEntry({ id: 'x-1', ledger: ledger.id, actor: kp.publicKey, ts: new Date().toISOString(), type: 'login', payload: { enc: false, data: { u: 1 } } }, kp.privateKey));
  ledger.seal();
  const pack = buildEvidencePack({ blocks: clone(ledger.blocks) });
  assert.strictEqual(pack.headers.length, 2);
  assert.strictEqual(pack.items.length, 9, 'non-agent entries are left out');
  const r = verifyEvidencePack(pack, ledger.checkpoint());
  assert.ok(r.valid && r.anchored, JSON.stringify(r.errors));
});

test('evidence pack: tampering is detected', async () => {
  const { ledger, rec } = setup();
  await runAgent(rec);
  ledger.seal();
  const pinned = ledger.checkpoint();
  const pack = buildEvidencePack({ blocks: clone(ledger.blocks) });

  const edited = clone(pack);
  edited.items[7].entry.payload.data.approver = 'human:someone-else';
  assert.ok(codes(verifyEvidencePack(edited, pinned)).includes('ENTRY_SIGNATURE'));

  const dropped = clone(pack);
  dropped.items.splice(5, 1); // hide the policy denial
  const d = verifyEvidencePack(dropped, pinned);
  assert.ok(d.valid, 'a filtered pack is still valid');
  assert.ok(wcodes(d).includes('SESSION_GAP'), 'but the gap in the session is reported');

  const reordered = clone(pack);
  [reordered.items[2].entry.payload.data.seq, reordered.items[4].entry.payload.data.seq] = [4, 2];
  assert.ok(!verifyEvidencePack(reordered, pinned).valid);

  const forgedHeader = clone(pack);
  forgedHeader.headers[0].merkleRoot = 'b'.repeat(64);
  assert.ok(codes(verifyEvidencePack(forgedHeader, pinned)).includes('HEADER_HASH'));

  const summary = clone(pack);
  summary.summary.denied = 0;
  assert.ok(wcodes(verifyEvidencePack(summary, pinned)).includes('SUMMARY_MISMATCH'));
});

test('evidence pack: filters by session and time; refuses an invalid chain', async () => {
  const ledger = new Ledger();
  const kp = generateKeyPair();
  const commitKey = randomBytes(32);
  const mk = (session) => new AgentRecorder({ ledger, privateKey: kp.privateKey, agentId: 'bot', session, commitKey });
  const a = mk('a');
  const b = mk('b');
  await a.end();
  await b.end();
  ledger.seal();
  const pack = buildEvidencePack({ blocks: clone(ledger.blocks), session: 'b' });
  assert.strictEqual(pack.items.length, 2);
  assert.ok(pack.items.every((i) => i.entry.payload.data.session === 'b'));
  assert.strictEqual(buildEvidencePack({ blocks: clone(ledger.blocks), to: '2000-01-01T00:00:00Z' }).items.length, 0);
  const broken = clone(ledger.blocks);
  broken[1].entries[0].payload.data.agentId = 'evil';
  assert.throws(() => buildEvidencePack({ blocks: broken }), (e) => e.code === 'CHAIN_INVALID');
  assert.ok(AGENT_EVENT_TYPES.includes('agent.override'));
});

test('crypto-shredding: destroying the commit key leaves the pack verifiable but the content unprovable', async () => {
  const { ledger, rec, commitKey } = setup();
  await rec.modelCall({ prompt: 'secret prompt', response: 'secret answer' });
  ledger.seal();
  const pack = buildEvidencePack({ blocks: clone(ledger.blocks) });
  const c = pack.items[1].entry.payload.data.input;
  assert.ok(verifyCommitment(c, 'secret prompt', commitKey));
  commitKey.fill(0); // key destroyed
  assert.ok(!verifyCommitment(c, 'secret prompt', commitKey));
  assert.ok(verifyEvidencePack(pack, ledger.checkpoint()).valid);
});

test('end to end: recorder posts to a real server, then the CLI exports and verifies the pack', async () => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const { execFileSync } = require('node:child_process');
  const { openService } = require('../src/service');
  const { httpSubmitter } = require('../src/agent');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tallyseal-agent-'));
  const kp = generateKeyPair();
  const svc = openService({ dataDir: dir, config: { adminToken: 'x'.repeat(32), allowedActors: [kp.publicKey], log: () => {} } });
  await new Promise((r) => svc.server.listen(0, '127.0.0.1', r));
  try {
    const url = `http://127.0.0.1:${svc.server.address().port}`;
    const rec = new AgentRecorder({ submit: httpSubmitter(url), ledgerId: svc.ledger.id, privateKey: kp.privateKey, agentId: 'ops-bot', commitKey: randomBytes(32), model: { provider: 'p', name: 'm' } });
    await runAgent(rec);
    svc.seal();
  } finally {
    await svc.close();
  }
  const bin = path.join(__dirname, '..', 'bin', 'kruger.js');
  const run = (args) => { try { return { code: 0, out: execFileSync(process.execPath, [bin, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }) }; } catch (e) { return { code: e.status, out: e.stdout }; } };
  const cp = path.join(dir, 'cp.json');
  assert.strictEqual(run(['checkpoint', '--data-dir', dir, '--out', cp]).code, 0);
  const packFile = path.join(dir, 'pack.json');
  const made = run(['agent-pack', '--data-dir', dir, '--out', packFile, '--report', path.join(dir, 'report.md')]);
  assert.strictEqual(made.code, 0, made.out);
  assert.strictEqual(JSON.parse(made.out).summary.events, 9);
  const ok = run(['verify-pack', '--pack', packFile, '--checkpoint', cp]);
  assert.strictEqual(ok.code, 0, ok.out);
  assert.deepStrictEqual([JSON.parse(ok.out).valid, JSON.parse(ok.out).anchored], [true, true]);
  const pack = JSON.parse(fs.readFileSync(packFile, 'utf8'));
  pack.items[0].entry.payload.data.agentId = 'someone-else';
  const bad = path.join(dir, 'bad.json');
  fs.writeFileSync(bad, JSON.stringify(pack));
  assert.strictEqual(run(['verify-pack', '--pack', bad, '--checkpoint', cp]).code, 2);
  assert.match(fs.readFileSync(path.join(dir, 'report.md'), 'utf8'), /Controls this evidence can support/);
  fs.rmSync(dir, { recursive: true, force: true });
});

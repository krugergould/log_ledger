'use strict';
// Runnable with plain node, no server and no files: node examples/agent-demo.js
// A pretend support agent looks up a customer, tries a refund that policy blocks, gets a human approval, and finishes.
// Every step is a signed ledger entry; prompts, params and outputs stay off the ledger as keyed commitments.
// Then it exports an evidence pack, verifies it offline, and shows that edits are caught.
const { randomBytes } = require('node:crypto');
const { Ledger } = require('../src/ledger');
const { generateKeyPair } = require('../src/crypto');
const { AgentRecorder, buildEvidencePack, verifyEvidencePack, renderPackReport, verifyCommitment } = require('../src/agent');

const show = (label, value) => console.log(`${label}:`, typeof value === 'string' ? value : JSON.stringify(value));

async function main() {
  const ledger = new Ledger(); // with a server: submit: httpSubmitter(url), ledgerId from GET /checkpoint
  const agentKey = generateKeyPair(); // the agent's signing key (keep it in a keystore: clearstamp keygen)
  const commitKey = randomBytes(32); // per-tenant key for commitments; destroy it to crypto-shred that tenant's content

  const rec = new AgentRecorder({
    ledger, privateKey: agentKey.privateKey, agentId: 'support-bot', principal: 'acct_7f3a', commitKey, commitKeyId: 'tenant-acme-2026',
    model: { provider: 'example', name: 'example-model', version: '2026-12' }, configVersion: 'prompt-v12',
  });

  const lookup = rec.wrapTool('crm.lookup', async (id) => ({ id, name: 'Dana Q.', plan: 'pro' }));
  const refund = rec.wrapTool('billing.refund', async (amount) => ({ refunded: amount }), {
    before: ([amount]) => (amount > 100 ? { allowed: false, decision: 'refunds over $100 need a human' } : { allowed: true }),
  });

  await rec.modelCall({ prompt: 'Customer 4821 wants $250 back for a double charge.', response: 'Look them up, then refund.' });
  const customer = await lookup('cus_4821');
  try { await refund(250); } catch (e) { show('policy', e.message); }
  await rec.approval({ approver: 'human:ops-lead', approved: true, action: 'refund $250 to cus_4821', tool: 'billing.refund' });
  await rec.end('ok');

  ledger.seal();
  const checkpoint = { ...ledger.checkpoint(), ledger: ledger.id }; // publish this somewhere you do not control
  show('events on the ledger', ledger.blocks[1].entries.map((e) => e.type));
  show('raw customer name on ledger?', JSON.stringify(ledger.blocks).includes('Dana'));

  const pack = buildEvidencePack({ blocks: ledger.blocks, complete: true });
  const result = verifyEvidencePack(pack, checkpoint);
  show('pack valid, anchored and complete', { valid: result.valid, anchored: result.anchored, complete: result.complete });
  console.log(`\n${renderPackReport(pack, result)}`);

  // You kept the lookup result in your own system; prove it is exactly what the agent saw.
  const out = pack.items.find((i) => i.entry.type === 'agent.tool_result').entry.payload.data.output;
  show('stored record matches the ledger', verifyCommitment(out, customer, commitKey));

  // Someone edits the approval in the pack: caught.
  const edited = JSON.parse(JSON.stringify(pack));
  edited.items.find((i) => i.entry.type === 'agent.approval').entry.payload.data.approver = 'human:intern';
  show('edited pack', verifyEvidencePack(edited, checkpoint).errors.map((e) => e.code));

  // Someone quietly drops the policy denial from the pack: the session gap is reported.
  const dropped = JSON.parse(JSON.stringify(pack));
  dropped.items = dropped.items.filter((i) => i.entry.type !== 'agent.policy_decision');
  show('pack with a hidden event', verifyEvidencePack(dropped, checkpoint).errors.map((e) => e.code));
}

main().catch((e) => { console.error(e); process.exitCode = 1; });

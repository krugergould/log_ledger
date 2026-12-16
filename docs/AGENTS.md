# Tallyseal for AI agents

Record every action an AI agent takes as a signed, tamper-evident ledger entry, keep private content off the ledger, and
hand an auditor an evidence pack they can verify offline without trusting you or the server.

```sh
node examples/agent-demo.js        # in-process demo: record, seal, export, verify, catch edits
```

## Recording

```js
const { AgentRecorder, httpSubmitter } = require('kruger-chain/src/agent');

const rec = new AgentRecorder({
  submit: httpSubmitter('http://127.0.0.1:8080'),   // or ledger: <in-process Ledger>
  ledgerId,                                          // from GET /checkpoint -> ledger (pin it)
  privateKey,                                        // the agent's Ed25519 key (kruger keygen; must be on the allowlist)
  agentId: 'support-bot',
  commitKey, commitKeyId: 'tenant-acme-2026',        // 32+ byte key that never leaves you
  model: { provider: 'example', name: 'example-model', version: '2026-12' },
  principal: 'customer:4821', configVersion: 'prompt-v12',
});

const refund = rec.wrapTool('billing.refund', doRefund, {
  before: ([amount]) => (amount > 100 ? { allowed: false, decision: 'needs a human' } : { allowed: true }),
});
await rec.modelCall({ prompt, response });
await refund(40);                                   // logs tool_call, then tool_result (ok, error or denied)
await rec.approval({ approver: 'human:ops-lead', approved: true, action: 'refund 250' });
await rec.end('ok');
```

Event types: `agent.session_start`, `agent.model_call`, `agent.tool_call`, `agent.tool_result`, `agent.policy_decision`,
`agent.approval`, `agent.override`, `agent.error`, `agent.session_end`.

Each entry's `payload.data` (schema v1) holds `session`, `seq`, `agentId`, `prev` (the entryHash of the previous event in
the session), and as relevant `model`, `principal`, `configVersion`, `tool`, `action`, `target`, `outcome`, `decision`,
`approver`, `error`, `parent` (the entry id this event responds to), `meta` (2 KB max) and the commitments `input`,
`output`, `params`. Unknown fields are refused, so raw content cannot slip in by accident.

## Privacy: commitments, not content

`input`, `output` and `params` are `{ alg: 'hmac-sha256', keyId, salt, c }`: an HMAC-SHA256 under your key over a random
salt and the canonical JSON of the value. Keep the content in your own systems if you need it.

- With the key and the stored content, `verifyCommitment` proves the content is exactly what the agent saw.
- Without the key, a commitment reveals nothing, and the salt stops equal values being linked across entries.
- Destroy the key to crypto-shred a tenant's content: the commitments become meaningless, and the chain still verifies.
  This follows the approach in EDPB Guidelines 02/2025 on blockchains (a plain hash of personal data is still personal data).

## Evidence packs

```sh
kruger checkpoint --data-dir ./data --out checkpoint.json      # publish this somewhere you do not control
kruger agent-pack --data-dir ./data --out pack.json --from 2026-12-01T00:00:00Z --report report.md
kruger verify-pack --pack pack.json --checkpoint checkpoint.json   # exit 0 only if valid AND anchored
```

A pack holds the selected agent entries, an inclusion proof for each, the block headers from the oldest selected block up
to the checkpoint, a summary and a control mapping. `verify-pack` checks header hashes and links, every signature, schema
and proof, and each session's `seq`/`prev` chain. A gap inside a session (for example, a filtered or hidden event) is a
warning; a broken link or duplicate `seq` is an error.

The control mapping says which controls the evidence **can support** (EU AI Act Articles 12, 19, 26; SOC 2 CC7.2, CC7.3,
CC8.1; ISO/IEC 42001 A.6.2.8; NIST SP 800-53 AU-9). It is evidence, not certification. Do not describe it as making
anyone compliant.

## What this does not guarantee

- **It records what the agent code sends it.** A buggy or compromised agent can skip calling the recorder. Wrap tools at
  the layer the agent cannot bypass (a tool gateway or MCP proxy) when that matters.
- **Approvals are signed by the agent's key in this version.** An `agent.approval` entry records who the agent says
  approved; it is not the human's own signature. Next step: let reviewers sign approvals with their own keys.
- **A pack is only as good as the checkpoint you compare it with.** Without an independently obtained checkpoint, a pack
  only shows it is self-consistent.
- **Timestamps are author-claimed** within the server's skew window. Trusted time (RFC 3161) is a planned next step.
- Everything in [SECURITY.md](../SECURITY.md) about the underlying ledger still applies.

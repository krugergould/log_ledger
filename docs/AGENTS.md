# Clearstamp for AI agents

Record every action an AI agent takes as a signed, tamper-evident ledger entry, keep private content off the ledger, and
hand an auditor an evidence pack they can verify offline without trusting you or the server for what the pack contains.
A normal pack proves its events are genuine, unaltered and in order; a `--complete` pack also proves none were left out.

```sh
node examples/agent-demo.js        # in-process demo: record, seal, export, verify, catch edits
```

## Recording

```js
const { AgentRecorder, httpSubmitter } = require('clearstamp/src/agent');

const rec = new AgentRecorder({
  submit: httpSubmitter('http://127.0.0.1:8080'),   // or ledger: <in-process Ledger>
  ledgerId,                                          // from GET /checkpoint -> ledger (pin it)
  privateKey,                                        // the agent's Ed25519 key (clearstamp keygen; must be on the allowlist)
  agentId: 'support-bot',
  commitKey, commitKeyId: 'tenant-acme-2026',        // 32+ byte key that never leaves you
  model: { provider: 'example', name: 'example-model', version: '2026-12' },
  principal: 'acct_7f3a', configVersion: 'prompt-v12',   // opaque id, not a name or email (plaintext, see below)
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
- **Only `input`, `output` and `params` are protected this way.** `principal`, `approver`, `target`, `decision`, `error`
  and `meta` are stored in plaintext and are permanent. Put opaque ids there (`acct_7f3a`, `reviewer_12`), never names,
  emails or other personal data, because destroying the key does not erase them.

## Reliability

- Events are signed and submitted strictly in order. A refused event (bad schema, 4xx) does not use up a `seq`.
- If a submit fails in a way that leaves the outcome unknown (timeout, network error, 5xx), the recorder retries the
  same signed entry and treats a "duplicate id" answer as success. If it still cannot confirm, it **halts**
  (`rec.halted`, error `RECORDER_HALTED`) rather than risk two events with the same `seq`. Start a new recorder (new
  session) to continue.
- `wrapTool` never throws because logging failed after the tool already ran: the tool's own result or error is returned,
  and the logging failure goes to `rec.logFailures` and the `onLogError` callback. This keeps a caller from retrying a
  payment that already happened.

## Framework adapters

`src/adapters.js` connects a recorder to common agent frameworks. It has no dependency on any of them: each adapter only
uses the framework's public shape, so plain objects work in tests.

```js
const { wrapAiSdkTools, aiSdkStepRecorder, wrapOpenAIAgentsTools, wrapMcpClient } = require('clearstamp/src/adapters');

// Vercel AI SDK: log every tool call and every model step.
const result = await generateText({ model, tools: wrapAiSdkTools(recorder, tools), onStepFinish: aiSdkStepRecorder(recorder, { provider: 'openai' }) });

// OpenAI Agents SDK: wrap function tools before handing them to the agent.
const agent = new Agent({ name: 'support', tools: wrapOpenAIAgentsTools(recorder, [lookupOrder, refund]) });

// MCP: wrap a connected client; callTool is logged, everything else passes through.
const mcp = wrapMcpClient(recorder, client, { target: 'mcp://files' });
```

- Each adapter accepts `before(input, toolName)`, the same policy hook as `wrapTool`, to block a call and record why.
- Arguments, results and prompts are committed, never stored. Tool names, outcomes, the model name and token counts are
  plain text.
- An MCP result with `isError: true` is recorded with outcome `error` and returned unchanged.
- `aiSdkStepRecorder` never throws: a logging failure goes to `onError`, so it cannot break the model call.
- The adapters record what the framework hands them. A tool the framework runs without going through `execute` or
  `invoke` (a hosted tool such as web search) is not recorded.

## Evidence packs

```sh
clearstamp checkpoint --data-dir ./data --out checkpoint.json      # publish this somewhere you do not control
clearstamp agent-pack --data-dir ./data --out pack.json --from 2026-12-01T00:00:00Z --complete --report report.md
clearstamp verify-pack --pack pack.json --checkpoint checkpoint.json --strict   # exit 0 only if valid, anchored, complete, no warnings
```

A pack holds the selected agent entries, an inclusion proof for each, the block headers from the oldest selected block up
to the checkpoint, a summary and a control mapping. `verify-pack` checks header hashes and links, every signature, schema
and proof, and each session's `seq`/`prev` chain. A gap inside a session, or a session with no start or end in the pack,
is a warning; a broken link, a duplicate `seq` or a change of signing key inside a session is an error.

**Inclusion versus completeness.** By default a pack shows that the events in it are genuine; whoever built it could
still have left events out (a whole session, or the last events of one). With `--complete`, the pack also carries every
entry of every block up to the checkpoint, the verifier recomputes each block, and the items must be exactly the agent
events that match the pack's filter. That exposes the other entries on the ledger, so keep agent events on a ledger of
their own if the rest must stay private. Agent entries that fail the schema are listed in `skipped`, never dropped silently.

The control mapping says which controls the evidence **can support** (EU AI Act Articles 12, 19, 26; SOC 2 CC7.2, CC7.3,
CC8.1; ISO/IEC 42001 A.6.2.8; NIST SP 800-53 AU-9). It is evidence, not certification. Do not describe it as making
anyone compliant.

## Trusted timestamps

Entry timestamps are claimed by the agent and only checked against the server clock. To show an auditor when the
evidence existed, timestamp the checkpoint a pack is anchored to with an RFC 3161 Time-Stamping Authority (TSA):

```sh
clearstamp timestamp --checkpoint checkpoint.json --out checkpoint.tsr            # sends only a hash of the checkpoint
clearstamp verify-timestamp --checkpoint checkpoint.json --tsr checkpoint.tsr --ca tsa-ca.pem
```

Hand the auditor `pack.json`, `checkpoint.json` and `checkpoint.tsr`. The timestamp shows that the checkpoint, and so every
event the pack anchors to it, existed no later than `genTime`, according to an authority independent of you. It does not
show that the events are true or complete, or when each one happened before that. Without `--ca` the TSA certificate
chain is not checked and the output says so. EU qualified timestamps need a qualified TSA on an EU trusted list. A
timestamp is evidence; it does not make anyone compliant.

## What this does not guarantee

- **Completeness only within the ledger.** Even a complete pack can only show what reached the ledger.
- **It records what the agent code sends it.** A buggy or compromised agent can skip calling the recorder. Wrap tools at
  the layer the agent cannot bypass (a tool gateway or MCP proxy) when that matters.
- **Approvals are signed by the agent's key in this version.** An `agent.approval` entry records who the agent says
  approved; it is not the human's own signature. Next step: let reviewers sign approvals with their own keys.
- **A pack is only as good as the checkpoint you compare it with.** Without an independently obtained checkpoint, a pack
  only shows it is self-consistent.
- **Timestamps are author-claimed** within the server's skew window. An RFC 3161 timestamp of the checkpoint (above)
  bounds when the evidence existed, not when each event happened.
- Everything in [SECURITY.md](../SECURITY.md) about the underlying ledger still applies.

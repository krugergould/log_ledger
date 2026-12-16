'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { randomBytes } = require('node:crypto');
const { Ledger } = require('../src/ledger');
const { generateKeyPair } = require('../src/crypto');
const { AgentRecorder, verifyCommitment } = require('../src/agent');
const {
  wrapAiSdkTools, aiSdkStepRecorder, wrapOpenAIAgentsTool, wrapOpenAIAgentsTools, wrapMcpClient,
} = require('../src/adapters');

function setup() {
  const ledger = new Ledger();
  const kp = generateKeyPair();
  const commitKey = randomBytes(32);
  const rec = new AgentRecorder({ ledger, privateKey: kp.privateKey, agentId: 'adapter-bot', session: 's-1', commitKey, model: { provider: 'test', name: 'm' } });
  const events = () => ledger.pending.map((e) => ({ type: e.type, ...e.payload.data }));
  return { ledger, rec, commitKey, events };
}

test('AI SDK: tools with execute are logged, client-side tools pass through, input is committed not stored', async () => {
  const { rec, commitKey, events } = setup();
  const seen = [];
  const tools = {
    weather: { description: 'weather', inputSchema: {}, execute: async (input, options) => { seen.push(options.toolCallId); return { tempC: 21, city: input.city }; } },
    confirm: { description: 'asks the user in the UI', inputSchema: {} },
  };
  const wrapped = wrapAiSdkTools(rec, tools);
  assert.strictEqual(wrapped.confirm, tools.confirm);
  assert.strictEqual(wrapped.weather.description, 'weather');
  assert.deepStrictEqual(await wrapped.weather.execute({ city: 'Lisbon' }, { toolCallId: 'call_1', messages: [], abortSignal: AbortSignal.timeout(1000) }), { tempC: 21, city: 'Lisbon' });
  assert.deepStrictEqual(seen, ['call_1']);
  const ev = events();
  assert.deepStrictEqual(ev.map((e) => e.type), ['agent.session_start', 'agent.tool_call', 'agent.tool_result']);
  assert.strictEqual(ev[1].tool, 'weather');
  assert.ok(verifyCommitment(ev[1].params, [{ city: 'Lisbon' }], commitKey));
  assert.ok(!JSON.stringify(ev).includes('Lisbon'));
  assert.strictEqual(ev[2].outcome, 'ok');
});

test('AI SDK: a policy can block a tool, and step results become model_call events with plain token counts', async () => {
  const { rec, events } = setup();
  let ran = false;
  const wrapped = wrapAiSdkTools(rec, { pay: { execute: async () => { ran = true; } } }, { before: (input, name) => (name === 'pay' && input.amount > 50 ? { allowed: false, decision: 'over limit' } : { allowed: true }) });
  await assert.rejects(wrapped.pay.execute({ amount: 90 }, {}), (e) => e.code === 'TOOL_DENIED');
  assert.strictEqual(ran, false);
  const onStepFinish = aiSdkStepRecorder(rec, { provider: 'openai' });
  await onStepFinish({ text: 'secret answer', toolCalls: [], finishReason: 'stop', usage: { inputTokens: 12, outputTokens: 5 }, request: { body: { prompt: 'secret' } }, response: { modelId: 'gpt-x' } });
  const mc = events().find((e) => e.type === 'agent.model_call');
  assert.deepStrictEqual(mc.model, { provider: 'openai', name: 'gpt-x' });
  assert.deepStrictEqual(mc.meta, { finishReason: 'stop', inputTokens: 12, outputTokens: 5 });
  assert.ok(!JSON.stringify(events()).includes('secret'));
  const errors = [];
  await aiSdkStepRecorder(rec, { provider: 'x'.repeat(500), onError: (e) => errors.push(e) })(undefined); // odd input never throws
  assert.ok(errors.length <= 1);
});

test('OpenAI Agents SDK: function tools have invoke logged with parsed arguments; hosted tools are untouched', async () => {
  const { rec, commitKey, events } = setup();
  class FunctionTool { constructor() { this.type = 'function'; this.name = 'lookup_order'; this.description = 'd'; } async invoke(ctx, input) { return `order ${JSON.parse(input).id} for ${ctx.user}`; } }
  const ft = new FunctionTool();
  const hosted = { type: 'hosted_tool', name: 'web_search' };
  const [wft, whosted] = wrapOpenAIAgentsTools(rec, [ft, hosted]);
  assert.strictEqual(whosted, hosted);
  assert.ok(wft instanceof FunctionTool);
  assert.strictEqual(wft.name, 'lookup_order');
  assert.strictEqual(await wft.invoke({ user: 'u1' }, '{"id":"A7"}'), 'order A7 for u1');
  const call = events().find((e) => e.type === 'agent.tool_call');
  assert.ok(verifyCommitment(call.params, [{ id: 'A7' }], commitKey));
  const broken = wrapOpenAIAgentsTool(rec, { name: 'boom', invoke: async () => { const e = new Error('nope'); e.code = 'UPSTREAM'; throw e; } });
  await assert.rejects(broken.invoke({}, 'not json'), (e) => e.code === 'UPSTREAM');
  const res = events().filter((e) => e.type === 'agent.tool_result').at(-1);
  assert.strictEqual(res.outcome, 'error');
  assert.strictEqual(res.error, 'UPSTREAM');
});

test('MCP: callTool is logged, isError results are recorded as errors and returned, other methods pass through', async () => {
  const { rec, commitKey, events } = setup();
  const client = {
    calls: 0,
    async callTool(params) { this.calls += 1; return params.name === 'bad' ? { isError: true, content: [{ type: 'text', text: 'failed' }] } : { content: [{ type: 'text', text: 'ok' }] }; },
    async listTools() { return { tools: [{ name: 'files.read' }] }; },
  };
  const wrapped = wrapMcpClient(rec, client, { target: 'mcp://files' });
  assert.deepStrictEqual(await wrapped.listTools(), { tools: [{ name: 'files.read' }] });
  assert.deepStrictEqual(await wrapped.callTool({ name: 'files.read', arguments: { path: '/etc/hosts' } }), { content: [{ type: 'text', text: 'ok' }] });
  const bad = await wrapped.callTool({ name: 'bad', arguments: {} });
  assert.strictEqual(bad.isError, true);
  assert.strictEqual(client.calls, 2);
  const ev = events();
  const calls = ev.filter((e) => e.type === 'agent.tool_call');
  assert.deepStrictEqual(calls.map((c) => c.tool), ['mcp:files.read', 'mcp:bad']);
  assert.strictEqual(calls[0].target, 'mcp://files');
  assert.ok(verifyCommitment(calls[0].params, [{ name: 'files.read', arguments: { path: '/etc/hosts' } }], commitKey));
  assert.deepStrictEqual(ev.filter((e) => e.type === 'agent.tool_result').map((r) => [r.outcome, r.error]), [['ok', undefined], ['error', 'TOOL_REPORTED_ERROR']]);
  assert.ok(!JSON.stringify(ev).includes('/etc/hosts'));
});

test('adapters refuse a missing recorder or a wrong shape', () => {
  const { rec } = setup();
  assert.throws(() => wrapAiSdkTools({}, {}), TypeError);
  assert.throws(() => wrapAiSdkTools(rec, null), TypeError);
  assert.throws(() => wrapOpenAIAgentsTools(rec, {}), TypeError);
  assert.throws(() => wrapMcpClient(rec, {}), TypeError);
});

test('review fix: a streaming AI SDK tool stays a generator, passes every value through, and logs the last as the result', async () => {
  const { rec, commitKey, events } = setup();
  const wrapped = wrapAiSdkTools(rec, { search: { execute: async function* gen(input) { yield { status: 'searching' }; yield { status: 'done', hits: input.q.length }; } } });
  const out = wrapped.search.execute({ q: 'abc' }, { toolCallId: 'c1' });
  assert.strictEqual(typeof out[Symbol.asyncIterator], 'function');
  const seen = [];
  for await (const v of out) seen.push(v);
  assert.deepStrictEqual(seen, [{ status: 'searching' }, { status: 'done', hits: 3 }]);
  const res = events().find((e) => e.type === 'agent.tool_result');
  assert.strictEqual(res.outcome, 'ok');
  assert.ok(verifyCommitment(res.output, { status: 'done', hits: 3 }, commitKey));
  const failing = wrapAiSdkTools(rec, { bad: { execute: async function* gen() { yield 1; throw new Error('stream broke'); } } });
  const got = [];
  await assert.rejects((async () => { for await (const v of failing.bad.execute({}, {})) got.push(v); })(), /stream broke/);
  assert.deepStrictEqual(got, [1]);
  assert.strictEqual(events().filter((e) => e.type === 'agent.tool_result').at(-1).outcome, 'error');
});

test('review fix: a denied OpenAI Agents tool returns the reason to the model; MCP names and private getters are handled', async () => {
  const { rec, events } = setup();
  const t = wrapOpenAIAgentsTool(rec, { name: 'refund', invoke: async () => 'refunded' }, { before: () => ({ allowed: false, decision: 'needs a human' }) });
  assert.match(await t.invoke({}, '{"amount":500}'), /denied by policy.*needs a human/);
  class Client { #ready = true; get ready() { return this.#ready; } async callTool() { return { content: [] }; } }
  const wrapped = wrapMcpClient(rec, new Client());
  assert.strictEqual(wrapped.ready, true);
  await wrapped.callTool(undefined);
  assert.strictEqual(events().filter((e) => e.type === 'agent.tool_call').at(-1).tool, 'mcp:tool');
});

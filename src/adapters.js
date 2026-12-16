'use strict';
// Adapters that plug an AgentRecorder into popular agent frameworks without adding a dependency on any of them.
// Each adapter only relies on the framework's public shape (a tools object, a tool's invoke function, an MCP client's
// callTool), so it keeps working across minor versions and is easy to test with plain objects.
//
// What an adapter records is exactly what wrapTool and modelCall record: names and outcomes in plain text, arguments,
// results and prompts as keyed commitments only.

const { AgentRecorder } = require('./agent');

function checkRecorder(recorder) {
  if (!(recorder instanceof AgentRecorder)) throw new TypeError('recorder must be an AgentRecorder');
}

function safeName(name, fallback) {
  const s = typeof name === 'string' && name.length > 0 ? name : fallback;
  return s.slice(0, 128);
}

function definedOnly(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v === undefined || v === null) continue;
    if (typeof v === 'number' && !Number.isFinite(v)) continue;
    out[k] = typeof v === 'string' ? v.slice(0, 256) : v;
  }
  return Object.keys(out).length ? out : undefined;
}

// run(push) drives a source and calls push(value) for each value; streamThrough returns an async generator of those values
// that ends when run resolves and throws what run throws.
function streamThrough(run) {
  const queue = [];
  let wake = null;
  let finished = false;
  let failure;
  const ping = () => { if (wake) { const w = wake; wake = null; w(); } };
  Promise.resolve()
    .then(() => run((v) => { queue.push(v); ping(); }))
    .then(() => { finished = true; }, (e) => { failure = e; finished = true; })
    .finally(ping);
  return (async function* stream() {
    for (;;) {
      if (queue.length) { yield queue.shift(); continue; }
      if (finished) { if (failure) throw failure; return; }
      await new Promise((r) => { wake = r; });
    }
  }());
}

// ------------------------------------------------------------------ Vercel AI SDK

/**
 * wrapAiSdkTools(recorder, tools, { before?, target? }) -> a new tools object for generateText / streamText.
 * Every tool with an execute function gets a logged execute: agent.tool_call before it runs (the input committed) and
 * agent.tool_result after (the output or error committed). Tools without execute (handled on the client) are passed through.
 * before(input, name) may return { allowed: false, decision } to block a call; the block is recorded and the call throws.
 */
function wrapAiSdkTools(recorder, tools, { before, target } = {}) {
  checkRecorder(recorder);
  if (!tools || typeof tools !== 'object') throw new TypeError('tools must be an object of AI SDK tools');
  const out = {};
  for (const [name, t] of Object.entries(tools)) {
    if (!t || typeof t.execute !== 'function') { out[name] = t; continue; }
    const execute = t.execute;
    const toolName = safeName(name, 'tool');
    const policy = typeof before === 'function' ? ([input]) => before(input, toolName) : undefined;
    const streaming = Object.prototype.toString.call(execute) === '[object AsyncGeneratorFunction]';
    out[name] = {
      ...t,
      // options carries toolCallId, messages and abortSignal; only the input is committed as the call's params.
      // A streaming tool (an async generator) must stay a generator, or the SDK would take the generator object itself as
      // the result: each value is passed through as it comes, and the last one is recorded as the result.
      execute: streaming
        ? (input, options) => streamThrough((push) => recorder.wrapTool(toolName, async (i) => {
          let last;
          for await (const v of execute.call(t, i, options)) { last = v; push(v); }
          return last;
        }, { before: policy, target })(input))
        : (input, options) => recorder.wrapTool(toolName, (i) => execute.call(t, i, options), { before: policy, target })(input),
    };
  }
  return out;
}

/**
 * aiSdkStepRecorder(recorder, { provider? }) -> async (step) => void, for onStepFinish.
 * Records one agent.model_call per step: the request body as the committed input, and the text, tool calls and finish
 * reason as the committed output. Token counts and the finish reason go in plain meta. Logging errors are swallowed
 * (passed to onError) so a logging problem never breaks the model call.
 */
function aiSdkStepRecorder(recorder, { provider = 'unknown', onError } = {}) {
  checkRecorder(recorder);
  return async (step) => {
    try {
      const s = step || {};
      const usage = s.usage || {};
      await recorder.modelCall({
        prompt: s.request && s.request.body !== undefined ? s.request.body : null,
        response: { text: s.text ?? null, toolCalls: s.toolCalls ?? [], finishReason: s.finishReason ?? null },
        model: { provider: safeName(provider, 'unknown'), name: safeName(s.response && s.response.modelId, 'unknown') },
        meta: definedOnly({
          finishReason: s.finishReason,
          inputTokens: usage.inputTokens ?? usage.promptTokens,
          outputTokens: usage.outputTokens ?? usage.completionTokens,
        }),
      });
    } catch (e) {
      if (typeof onError === 'function') { try { onError(e); } catch { /* ignore */ } }
    }
  };
}

// ------------------------------------------------------------------ OpenAI Agents SDK

function parseMaybeJson(input) {
  if (typeof input !== 'string') return input;
  try { return JSON.parse(input); } catch { return input; }
}

/**
 * wrapOpenAIAgentsTool(recorder, tool, { before?, target? }) -> a copy of a function tool (from tool({...})) whose invoke
 * is logged. The SDK passes the arguments as a JSON string; the parsed value is what gets committed. Non-function tools
 * (hosted tools such as web search) have no invoke and are returned unchanged.
 */
function wrapOpenAIAgentsTool(recorder, tool, { before, target } = {}) {
  checkRecorder(recorder);
  if (!tool || typeof tool !== 'object') throw new TypeError('tool must be an OpenAI Agents SDK tool');
  if (typeof tool.invoke !== 'function') return tool;
  const invoke = tool.invoke;
  const toolName = safeName(tool.name, 'tool');
  const policy = typeof before === 'function' ? ([args]) => before(args, toolName) : undefined;
  const copy = Object.assign(Object.create(Object.getPrototypeOf(tool)), tool);
  copy.invoke = async (runContext, input, details) => {
    try {
      return await recorder.wrapTool(toolName, () => invoke.call(tool, runContext, input, details), { before: policy, target })(parseMaybeJson(input));
    } catch (e) {
      // A blocked call is recorded already. Return the reason to the model as the tool's output, the way the SDK reports
      // tool errors, instead of aborting the whole run. Every other error is rethrown unchanged.
      if (e && e.code === 'TOOL_DENIED') return `Tool call denied by policy: ${e.message}`;
      throw e;
    }
  };
  return copy;
}

/** wrapOpenAIAgentsTools(recorder, tools[], opts) -> tools[] with every function tool wrapped. */
function wrapOpenAIAgentsTools(recorder, tools, opts) {
  if (!Array.isArray(tools)) throw new TypeError('tools must be an array');
  return tools.map((t) => wrapOpenAIAgentsTool(recorder, t, opts));
}

// ------------------------------------------------------------------ Model Context Protocol

/**
 * wrapMcpClient(recorder, client, { prefix = 'mcp:', before?, target? }) -> a proxy of an MCP client.
 * callTool(params, ...rest) is logged as tool `${prefix}${params.name}` with { name, arguments } committed. A result with
 * isError: true is recorded with outcome error and returned unchanged, as MCP expects. Every other method and property
 * passes straight through to the client.
 */
function wrapMcpClient(recorder, client, { prefix = 'mcp:', before, target } = {}) {
  checkRecorder(recorder);
  if (!client || typeof client.callTool !== 'function') throw new TypeError('client must be an MCP client with callTool');
  const callTool = (params, ...rest) => {
    const toolName = safeName(params && typeof params.name === 'string' && params.name ? `${prefix}${params.name}` : '', `${prefix}tool`);
    const policy = typeof before === 'function' ? ([p]) => before(p, toolName) : undefined;
    return recorder.wrapTool(
      toolName,
      (p) => client.callTool(p, ...rest),
      { before: policy, target, isError: (r) => !!r && r.isError === true },
    )(params);
  };
  return new Proxy(client, {
    get(obj, prop) {
      if (prop === 'callTool') return callTool;
      const v = Reflect.get(obj, prop); // the client as this, so getters that use #private fields keep working
      return typeof v === 'function' ? v.bind(obj) : v;
    },
  });
}

module.exports = {
  wrapAiSdkTools,
  aiSdkStepRecorder,
  wrapOpenAIAgentsTool,
  wrapOpenAIAgentsTools,
  wrapMcpClient,
};

import { b64, digest, HttpError, json, obj, readJson, unb64 } from './core.js';
import { appFor } from './feishu.js';
import { allowedTools, applicationAccess, getKey } from './mcp-keys.js';
import { bearer, challenge } from './oauth.js';
import { invokeTool } from './tools.js';

const VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const PAGE_SIZE = 500;
const reply = (id, result) => json({ jsonrpc: '2.0', id, result });
const errorReply = (id, code, message, status = 200) => json({ jsonrpc: '2.0', id, error: { code, message } }, status);

export async function mcp(request, env, key) {
  const origin = request.headers.get('Origin');
  if (origin && ![env.WEB_ORIGIN, env.PUBLIC_ORIGIN, 'https://chatgpt.com', 'https://www.chatgpt.com', 'https://cursor.com'].includes(origin)) {
    return errorReply(null, -32600, 'Invalid Origin', 403);
  }
  const account = await bearer(request, env, key);
  if (!account) return challenge(request, env, key);
  if (request.method !== 'POST') return new Response(null, { status: 405, headers: { Allow: 'POST' } });
  const requestedVersion = request.headers.get('MCP-Protocol-Version');
  if (requestedVersion && !VERSIONS.includes(requestedVersion)) return errorReply(null, -32600, 'Unsupported MCP version', 400);
  let message;
  try { message = await readJson(request, 3145728); }
  catch (error) { return errorReply(null, -32700, 'Invalid JSON request', error.status || 400); }
  const { id, method, params } = message;
  if (message.jsonrpc !== '2.0' || typeof method !== 'string' ||
    (id !== undefined && !['number', 'string'].includes(typeof id))) return errorReply(null, -32600, 'Invalid Request', 400);
  if (id === undefined) return new Response(null, { status: 202 });
  if (method === 'initialize') {
    const offered = params?.protocolVersion;
    return reply(id, { protocolVersion: VERSIONS.includes(offered) ? offered : VERSIONS[0],
      capabilities: { tools: { listChanged: false } }, serverInfo: { name: 'feishu-mcp', version: '1.3.2' } });
  }
  if (method === 'ping') return reply(id, {});
  if (method !== 'tools/list' && method !== 'tools/call') return errorReply(id, -32601, 'Method not found');
  const app = await appFor(env, account.uid);
  if (!app || app.app_key !== account.app_key) return challenge(request, env, key);
  const upstream = await applicationAccess(env, app);
  if (key) {
    const latest = await getKey(env, key.id);
    if (!latest || latest.generation !== key.generation) return challenge(request, env, key);
    key = latest;
  }
  const { access, tools } = allowedTools(upstream, key ? JSON.parse(key.rules) : null);
  if (method === 'tools/list') {
    const signature = (await digest(tools.map((tool) => tool.name + tool.inputSchema.properties.identity.enum.join()).join('\n'))).slice(0, 16);
    let from = 0;
    if (params?.cursor !== undefined) {
      try {
        const [version, index] = new TextDecoder().decode(unb64(params.cursor)).split(':');
        from = Number(index);
        if (version !== signature || !Number.isInteger(from) || from < 0 || from >= tools.length) throw new Error();
      } catch { return errorReply(id, -32602, 'Invalid cursor'); }
    }
    const next = from + PAGE_SIZE;
    return reply(id, { tools: tools.slice(from, next), ...(next < tools.length ?
      { nextCursor: b64(new TextEncoder().encode(signature + ':' + next)) } : {}) });
  }
  if (typeof params?.name !== 'string' || (params.arguments !== undefined && !obj(params.arguments))) {
    return errorReply(id, -32602, 'Invalid tool parameters');
  }
  try {
    if (key && !tools.some((tool) => tool.name === params.name)) throw new HttpError(403, '此 MCP Key 未开放该工具');
    return reply(id, await invokeTool(env, app, access, params.name, params.arguments || {}));
  } catch (error) {
    return reply(id, { isError: true, content: [{ type: 'text', text: error instanceof HttpError ? error.message : '飞书请求失败，请重试' }] });
  }
}

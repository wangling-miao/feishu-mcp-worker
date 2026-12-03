import { ADMIN, login, logout, session } from './accounts.js';
import { appFor, beginFeishu, currentTenantScopes, finishFeishu, grantsFor, saveApplication } from './feishu.js';
import { capabilitySet, toolList } from './tools.js';
import { authorize, authorizationMetadata, exchange, protectedResource, register } from './oauth.js';
import { HttpError, json, now, rate, redirect, safeList, sameOrigin, securityHeaders, sql, unique } from './core.js';
import { mcp } from './mcp.js';
import { getKey, keyIdPattern, manageKeys } from './mcp-keys.js';

const keyApi = new RegExp(`^/api/mcp-keys(?:/(${keyIdPattern})(?:/(rotate))?)?$`);
const keyEndpoint = new RegExp(`^/mcp/(${keyIdPattern})$`);
const keyResourceMetadata = new RegExp(`^/\\.well-known/oauth-protected-resource/mcp/(${keyIdPattern})$`);
const keyAuthorizationMetadata = new RegExp(`^/\\.well-known/oauth-authorization-server/oauth/mcp/(${keyIdPattern})$`);
const keyOAuth = new RegExp(`^/oauth/mcp/(${keyIdPattern})/(authorize|token)$`);

const consentCss = `*{box-sizing:border-box}body{font:15px system-ui,sans-serif;color:#172036;background:radial-gradient(ellipse at 69% 2%,#354476 0%,transparent 51%),#162039;display:grid;min-height:100dvh;place-items:center;margin:0;padding:20px}
main{background:#fff;border:1px solid #d9deed;border-radius:16px;box-shadow:0 16px 50px #0e143562;padding:28px;width:min(100%,405px)}h1{font-size:26px;letter-spacing:-.04em;margin:22px 0 13px}
p:not(.brand){color:#58647a;line-height:1.65;overflow-wrap:anywhere}.brand{font-weight:740;color:#414dc8;margin:0}
form{display:flex;gap:8px;justify-content:flex-end;margin-top:22px}
button{font:inherit;font-weight:650;border:1px solid #dce2ec;border-radius:8px;background:#fff;color:#394761;padding:9px 12px;cursor:pointer}
button:focus-visible{outline:2px solid #6978ec;outline-offset:3px}
button[value=allow]{background:#414dc8;color:#fff;border-color:#414dc8}`;

function cors(request, response, env) {
  if (request.headers.get('Origin') !== env.WEB_ORIGIN) return response;
  const headers = new Headers(response.headers);
  headers.set('Access-Control-Allow-Origin', env.WEB_ORIGIN);
  headers.set('Access-Control-Allow-Credentials', 'true');
  headers.set('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
  headers.set('Access-Control-Allow-Headers', 'Content-Type');
  headers.append('Vary', 'Origin');
  return new Response(response.body, { status: response.status, headers });
}

async function api(request, env, path) {
  sameOrigin(request, env);
  const method = request.method;
  if (method === 'OPTIONS') return new Response(null, { status: 204, headers: { 'Access-Control-Max-Age': '600' } });
  if (path === '/api/session' && method === 'POST') return login(request, env);
  if (path === '/api/session' && method === 'DELETE') return logout(request, env);
  const active = await session(request, env);
  if (!active) return json({ error: '请先登录' }, 401);

  if (path === '/api/application' && method === 'PUT') {
    await rate(env, 'application:' + active.uid, 20, 3600);
    return saveApplication(request, env, active);
  }
  const app = await appFor(env, active.uid);
  const keyManagement = keyApi.exec(path);
  if (keyManagement) return manageKeys(request, env, app, keyManagement[1], keyManagement[2]);
  if (path === '/api/application' && method === 'DELETE') {
    await sql(env, 'DELETE FROM apps WHERE uid=?', active.uid).run();
    return json({ ok: true });
  }
  if (path === '/api/application/authorize' && method === 'POST') {
    await rate(env, 'feishu:' + active.uid, 30, 600);
    return beginFeishu(env, app, active);
  }
  if (path === '/api/clients/revoke' && method === 'POST') {
    await env.DB.batch([sql(env, 'DELETE FROM oauth_tokens WHERE uid=?', active.uid),
      sql(env, 'DELETE FROM oauth_codes WHERE uid=?', active.uid)]);
    return json({ ok: true });
  }
  if (path !== '/api/session' || method !== 'GET') return json({ error: '页面不存在' }, 404);
  let application = null;
  if (app) {
    const [grants, scopes] = await Promise.all([grantsFor(env, app), currentTenantScopes(env, app)]);
    const available = app.profile ? toolList(capabilitySet(grants, scopes)) : [];
    application = {
      appId: app.app_id, profile: app.profile && JSON.parse(app.profile),
      requestedScopes: safeList(app.requested), connected: Boolean(app.profile && (grants.length || scopes.length)),
      pending: Boolean(app.profile && !grants.length),
      count: available.length, userScopes: unique(grants.flatMap((g) => safeList(g.scopes))), tenantScopes: scopes, scopeCount: unique([...scopes, ...grants.flatMap((g) => safeList(g.scopes))]).length,
    };
  }
  const mcpUrl = env.PUBLIC_ORIGIN + '/mcp';
  return json({
    username: active.uid, admin: active.uid === ADMIN, application,
    callback: env.PUBLIC_ORIGIN + '/oauth/feishu/callback',
    clients: { cursor: { mcpServers: { feishu: { url: mcpUrl } } }, chatgpt: { name: '飞书 MCP', url: mcpUrl, authentication: 'OAuth' } },
  });
}

async function run(request, env) {
  const url = new URL(request.url);
  if (!env.PUBLIC_ORIGIN || !env.WEB_ORIGIN || url.origin !== env.PUBLIC_ORIGIN) {
    return json({ error: 'Host not configured' }, 421);
  }
  const path = url.pathname;
  const method = request.method;
  if (path.startsWith('/api/')) return api(request, env, path);
  if (path === '/mcp') return mcp(request, env);
  const endpoint = keyEndpoint.exec(path);
  const resourceMetadata = method === 'GET' && keyResourceMetadata.exec(path);
  const authMetadata = method === 'GET' && keyAuthorizationMetadata.exec(path);
  const oauth = keyOAuth.exec(path);
  const scoped = endpoint || resourceMetadata || authMetadata || oauth;
  if (scoped) {
    const key = await getKey(env, scoped[1]);
    if (!key) return json({ error: 'MCP Key 不存在' }, 404);
    if (endpoint) return mcp(request, env, key);
    if (resourceMetadata) return protectedResource(env, key);
    if (authMetadata) return authorizationMetadata(env, key);
    if (oauth[2] === 'authorize' && ['GET', 'POST'].includes(method)) return authorize(request, env, url, key);
    if (oauth[2] === 'token' && method === 'POST') return exchange(request, env, key);
    return json({ error: '请求方式不支持' }, 405);
  }
  if (method === 'GET') {
    if (path === '/') return redirect(env.WEB_ORIGIN + '/');
    if (path === '/health') return json({ ok: true });
    if (['/.well-known/oauth-protected-resource/mcp', '/.well-known/oauth-protected-resource'].includes(path)) return protectedResource(env);
    if (path === '/.well-known/oauth-authorization-server') return authorizationMetadata(env);
    if (path === '/oauth/feishu/callback') return finishFeishu(request, env, url);
    if (path === '/consent.css') return new Response(consentCss, { headers: { 'Content-Type': 'text/css; charset=utf-8' } });
  }
  if (path === '/oauth/authorize' && ['GET', 'POST'].includes(method)) return authorize(request, env, url);
  if (path === '/oauth/register' && method === 'POST') return register(request, env);
  if (path === '/oauth/token' && method === 'POST') return exchange(request, env);
  return json({ error: '页面不存在' }, 404);
}

export default {
  async fetch(request, env) {
    let response;
    try {
      response = await run(request, env);
    } catch (error) {
      response = error instanceof HttpError ? json({ error: error.message }, error.status) : json({ error: '服务暂时不可用' }, 500);
    }
    if (new URL(request.url).pathname.startsWith('/api/')) response = cors(request, response, env);
    return securityHeaders(response, env.PUBLIC_ORIGIN?.startsWith('https:'));
  },
  async scheduled(_event, env) {
    const cutoff = now();
    const expire = ['sessions', 'attempts', 'upstream_states', 'oauth_codes', 'oauth_tokens'];
    await env.DB.batch(expire.map((table) => sql(env, `DELETE FROM ${table} WHERE expires<=?`, cutoff)));
  },
};

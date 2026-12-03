import { accountEpoch, session } from './accounts.js';
import { appFor } from './feishu.js';
import { authenticateKey, mcpResource, oauthEpoch, oauthIssuer, oauthPrefix } from './mcp-keys.js';
import { digest, equal, h, HttpError, json, now, random, rate, readJson, redirect, safeList, sql, textBody } from './core.js';

const SCOPE = 'feishu:mcp';
const ACCESS_TTL = 3600;
const REFRESH_TTL = 60 * 60 * 24 * 30;
const metadata = (env, key) => env.PUBLIC_ORIGIN + '/.well-known/oauth-protected-resource/mcp' + (key ? '/' + key.id : '');
const validProof = (value) => /^[A-Za-z0-9._~-]{43,128}$/.test(value || '');

export function protectedResource(env, key) {
  return json({ resource: mcpResource(env, key), authorization_servers: [oauthIssuer(env, key)],
    scopes_supported: [SCOPE], bearer_methods_supported: ['header'], resource_name: '飞书 MCP' });
}

export function authorizationMetadata(env, key) {
  const prefix = env.PUBLIC_ORIGIN + oauthPrefix(key);
  return json({
    issuer: oauthIssuer(env, key),
    authorization_endpoint: prefix + '/authorize',
    token_endpoint: prefix + '/token',
    registration_endpoint: env.PUBLIC_ORIGIN + '/oauth/register',
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    token_endpoint_auth_methods_supported: ['none'],
    code_challenge_methods_supported: ['S256'],
    scopes_supported: [SCOPE],
  });
}

function validRedirect(value) {
  if (typeof value !== 'string' || value.length > 2048 || /[\s\\]/.test(value)) return false;
  try {
    const u = new URL(value);
    if (u.hash || u.username || u.password || !u.hostname) return false;
    if (u.protocol === 'https:') return true;
    if (u.protocol === 'http:') return ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
    return ['cursor:', 'cursor-beta:'].includes(u.protocol);
  } catch {
    return false;
  }
}

export async function register(request, env) {
  await rate(env, 'register:' + await digest(request.headers.get('CF-Connecting-IP') || 'local'), 100, 3600);
  const body = await readJson(request, 16000);
  const redirects = body.redirect_uris;
  if (!Array.isArray(redirects) || !redirects.length || redirects.length > 8 || !redirects.every(validRedirect)
    || (body.token_endpoint_auth_method && body.token_endpoint_auth_method !== 'none')) {
    return json({ error: 'invalid_client_metadata' }, 400);
  }
  const id = random(24);
  const name = typeof body.client_name === 'string' ? body.client_name.trim().slice(0, 96) : '';
  await sql(env, 'INSERT INTO oauth_clients VALUES (?,?,?,?)', id, name || 'MCP 客户端', JSON.stringify(redirects), now()).run();
  return json({ client_id: id, client_id_issued_at: now(), client_name: name || 'MCP 客户端',
    redirect_uris: redirects, token_endpoint_auth_method: 'none', response_types: ['code'],
    grant_types: ['authorization_code', 'refresh_token'], scope: SCOPE }, 201);
}

function scopeOk(value) {
  return !value || value.trim().split(/\s+/).every((s) => s === SCOPE);
}

function queryOk(query, env, key) {
  return !query.has('resource') || (query.getAll('resource').length === 1 && query.get('resource') === mcpResource(env, key));
}

function replyToClient(uri, state, values) {
  const target = new URL(uri);
  for (const [key, value] of Object.entries(values)) target.searchParams.set(key, value);
  if (state) target.searchParams.set('state', state);
  return redirect(target.toString());
}

export async function authorize(request, env, url, key) {
  const isPost = request.method === 'POST';
  if (isPost && request.headers.get('Origin') !== env.PUBLIC_ORIGIN) throw new HttpError(403, '请求来源无效');
  const q = url.searchParams;
  const clientId = q.get('client_id');
  const callback = q.get('redirect_uri');
  const client = clientId && await sql(env, 'SELECT * FROM oauth_clients WHERE id=?', clientId).first();
  if (!client || !safeList(client.redirects).includes(callback)) throw new HttpError(400, '客户端回调地址无效');
  if (q.get('response_type') !== 'code' || q.get('code_challenge_method') !== 'S256'
    || !/^[\w-]{43}$/.test(q.get('code_challenge') || '') || !scopeOk(q.get('scope')) || !queryOk(q, env, key)) {
    return replyToClient(callback, q.get('state'), { error: 'invalid_request' });
  }
  const active = await session(request, env);
  const returnTo = env.WEB_ORIGIN + '/?authorize=' + encodeURIComponent(url.pathname + url.search);
  if (!active) return redirect(returnTo);
  const app = await appFor(env, active.uid);
  if (key && (active.uid !== key.uid || app?.app_key !== key.app_key)) {
    throw new HttpError(403, '请使用创建此 MCP Key 的账户登录');
  }
  if (!app?.profile) return redirect(returnTo);
  if (isPost) {
    const body = new URLSearchParams(await textBody(request, 1024));
    if (body.get('decision') !== 'allow') return replyToClient(callback, q.get('state'), { error: 'access_denied' });
    const code = random();
    await sql(env, 'INSERT INTO oauth_codes VALUES (?,?,?,?,?,?,?,?,?)', await digest(code), active.uid, app.app_key,
      oauthEpoch(active.epoch, key), client.id, callback, q.get('code_challenge'), mcpResource(env, key), now() + 180).run();
    return replyToClient(callback, q.get('state'), { code });
  }
  const profile = JSON.parse(app.profile);
  const form = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
  <title>连接飞书 MCP</title><link rel="stylesheet" href="/consent.css"></head><body><main><p class="brand">飞书 MCP</p>
  <h1>连接客户端</h1><p><b>${h(client.name)}</b> · ${h(new URL(callback).hostname)}</p>
  <p>飞书账户 <b>${h(profile.name)}</b></p>${key ? `<p>MCP Key <b>${h(key.name)}</b></p>` : ''}<form method="post" action="${h(url.pathname + url.search)}">
  <button name="decision" value="deny">取消</button><button name="decision" value="allow" autofocus>允许连接</button>
  </form></main></body></html>`;
  const callbackUrl = new URL(callback);
  const callbackTarget = callbackUrl.origin === 'null' ? callbackUrl.protocol : callbackUrl.origin;
  const policy = `default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' ${callbackTarget}`;
  return new Response(form, { headers: {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Security-Policy': policy,
    // A no-referrer policy makes browsers send a null Origin on the consent form POST.
    'Referrer-Policy': 'strict-origin',
  } });
}

async function tokenAccount(env, row, key) {
  if (!row) return false;
  const epoch = await accountEpoch(env, row.uid);
  if (!epoch || !equal(oauthEpoch(epoch, key), row.epoch)) return false;
  return key ? row.app_key === key.app_key && row.uid === key.uid :
    (await appFor(env, row.uid))?.app_key === row.app_key;
}

async function issue(env, row, family) {
  const access = random();
  const refresh = random();
  const insert = (hash, kind, ttl) => sql(env, `INSERT INTO oauth_tokens
    (hash,kind,family,uid,app_key,epoch,client,resource,expires) VALUES (?,?,?,?,?,?,?,?,?)`,
  hash, kind, family, row.uid, row.app_key, row.epoch, row.client, row.resource, now() + ttl);
  await env.DB.batch([insert(await digest(access), 'access', ACCESS_TTL), insert(await digest(refresh), 'refresh', REFRESH_TTL)]);
  return json({ token_type: 'Bearer', access_token: access, expires_in: ACCESS_TTL, refresh_token: refresh, scope: SCOPE });
}

export async function exchange(request, env, key) {
  if (request.headers.get('Content-Type')?.split(';')[0].trim() !== 'application/x-www-form-urlencoded') {
    return json({ error: 'invalid_request' }, 400);
  }
  const q = new URLSearchParams(await textBody(request, 16000));
  const client = q.get('client_id');
  const invalid = () => json({ error: 'invalid_grant' }, 400);
  if (!client || !queryOk(q, env, key) || !scopeOk(q.get('scope'))) return json({ error: 'invalid_request' }, 400);
  const resource = mcpResource(env, key);
  if (q.get('grant_type') === 'authorization_code') {
    if (!validProof(q.get('code')) || !validProof(q.get('code_verifier'))) return invalid();
    const hash = await digest(q.get('code'));
    const row = await sql(env, `SELECT * FROM oauth_codes WHERE hash=? AND client=? AND redirect=? AND resource=? AND expires>?`,
      hash, client, q.get('redirect_uri'), resource, now()).first();
    if (!await tokenAccount(env, row, key) || !equal(row.challenge, await digest(q.get('code_verifier')))) return invalid();
    const claim = await sql(env, 'DELETE FROM oauth_codes WHERE hash=? RETURNING hash', hash).first();
    return claim ? issue(env, row, random(18)) : invalid();
  }
  if (q.get('grant_type') === 'refresh_token') {
    if (!validProof(q.get('refresh_token'))) return invalid();
    const hash = await digest(q.get('refresh_token'));
    const row = await sql(env, 'SELECT * FROM oauth_tokens WHERE hash=? AND kind=? AND client=? AND resource=? AND expires>?',
      hash, 'refresh', client, resource, now()).first();
    if (!await tokenAccount(env, row, key) || row.used) return invalid();
    const claim = await sql(env, 'UPDATE oauth_tokens SET used=1 WHERE hash=? AND used=0 RETURNING hash', hash).first();
    return claim ? issue(env, row, row.family) : invalid();
  }
  return json({ error: 'unsupported_grant_type' }, 400);
}

export async function bearer(request, env, key) {
  const token = /^Bearer ((?:fmk_)?[\w-]{43})$/i.exec(request.headers.get('Authorization') || '')?.[1];
  if (!token) return null;
  if (token.length !== 43) return authenticateKey(env, key, token);
  const row = await sql(env, 'SELECT * FROM oauth_tokens WHERE hash=? AND kind=? AND resource=? AND expires>?',
    await digest(token), 'access', mcpResource(env, key), now()).first();
  return await tokenAccount(env, row, key) ? row : null;
}

export function challenge(request, env, key) {
  const provided = request.headers.has('Authorization');
  return json({ error: provided ? 'invalid_token' : 'unauthorized' }, 401, {
    'WWW-Authenticate': `Bearer resource_metadata="${metadata(env, key)}", scope="${SCOPE}"${provided ? ', error="invalid_token"' : ''}`,
  });
}

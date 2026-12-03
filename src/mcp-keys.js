import { accountEpoch } from './accounts.js';
import { digest, equal, HttpError, json, list, now, obj, random, readJson, sql, unique } from './core.js';
import { currentTenantScopes, grantsFor } from './feishu.js';
import { capabilitySet, namedTool, toolList } from './tools.js';

export const keyIdPattern = '[A-Za-z0-9_-]{16}';
const keySecretPattern = /^fmk_[A-Za-z0-9_-]{43}$/;
const defaultIdentities = ['user', 'tenant'];

export const mcpResource = (env, key) => env.PUBLIC_ORIGIN + '/mcp' + (key ? '/' + key.id : '');
export const oauthPrefix = (key) => key ? '/oauth/mcp/' + key.id : '/oauth';
export const oauthIssuer = (env, key) => env.PUBLIC_ORIGIN + (key ? oauthPrefix(key) : '');
export const oauthEpoch = (epoch, key) => key ? epoch + ':' + key.generation : epoch;

export function getKey(env, id) {
  return sql(env, `SELECT mcp_keys.*, apps.uid FROM mcp_keys JOIN apps USING(app_key)
    WHERE mcp_keys.id=? AND apps.profile IS NOT NULL`, id).first();
}

export async function authenticateKey(env, key, token) {
  if (!key || !keySecretPattern.test(token) || !equal(await digest(token), key.secret_hash)) return null;
  return await accountEpoch(env, key.uid) ? { uid: key.uid, app_key: key.app_key } : null;
}

export function allowedTools(access, rules) {
  const identities = rules?.identities || defaultIdentities;
  const effective = {
    user: identities.includes('user') ? access.user : [],
    tenant: identities.includes('tenant') ? access.tenant : [],
  };
  const names = rules?.mode === 'custom' ? new Set(rules.tools) : null;
  const tools = toolList(effective, !rules || rules.mode === 'all').filter((tool) => {
    if (names) return names.has(tool.name);
    return rules?.mode !== 'read' || tool.annotations.readOnlyHint;
  });
  return { access: effective, tools };
}

export async function applicationAccess(env, app) {
  const [grants, scopes] = await Promise.all([grantsFor(env, app), currentTenantScopes(env, app)]);
  return capabilitySet(grants, scopes);
}

function rulesFrom(body) {
  const name = typeof body.name === 'string' ? body.name.trim() : '';
  const { rules } = body;
  if (!name || name.length > 64) throw new HttpError(400, '请输入 1 到 64 个字符的名称');
  if (!obj(rules) || !['read', 'custom', 'all'].includes(rules.mode)
    || !Array.isArray(rules.identities) || !rules.identities.length || rules.identities.length > 2
    || !rules.identities.every((identity) => defaultIdentities.includes(identity))) {
    throw new HttpError(400, '请选择权限模式和调用身份');
  }
  const tools = rules.mode === 'custom' ? rules.tools : [];
  if (!Array.isArray(tools) || tools.length > 500 || !tools.every(namedTool) || (rules.mode === 'custom' && !tools.length)) {
    throw new HttpError(400, '请至少选择一个可用工具');
  }
  return { name, rules: { mode: rules.mode, identities: unique(rules.identities), tools: unique(tools) } };
}

function exportKey(env, key, secret) {
  const url = mcpResource(env, key);
  const cursorEndpoint = { url };
  if (secret) cursorEndpoint.headers = { Authorization: 'Bearer ' + secret };
  return {
    id: key.id, name: key.name, rules: JSON.parse(key.rules), updated: key.updated,
    clients: {
      cursor: { mcpServers: { ['feishu-' + key.id]: cursorEndpoint } },
      chatgpt: { name: key.name, url, authentication: 'OAuth' },
    },
    ...(secret ? { secret } : {}),
  };
}

async function keyOverview(env, app) {
  if (!app?.profile) return json({ connected: false, keys: [], tools: [] });
  const [access, rows] = await Promise.all([
    applicationAccess(env, app),
    list(sql(env, 'SELECT id,name,rules,updated FROM mcp_keys WHERE app_key=? ORDER BY updated DESC,id', app.app_key)),
  ]);
  return json({
    connected: true,
    keys: rows.map((row) => ({ ...exportKey(env, row), count: allowedTools(access, JSON.parse(row.rules)).tools.length })),
    tools: toolList(access, false).map((tool) => ({
      name: tool.name, description: tool.description, identities: tool.inputSchema.properties.identity.enum,
      readOnly: tool.annotations.readOnlyHint,
    })),
  });
}

export async function manageKeys(request, env, app, id, action) {
  if (!id && request.method === 'GET') return keyOverview(env, app);
  if (!app?.profile) throw new HttpError(id ? 404 : 409, id ? 'MCP Key 不存在' : '请先连接飞书');
  if (!id && request.method === 'POST') {
    const { name, rules } = rulesFrom(await readJson(request));
    const secret = 'fmk_' + random();
    const created = await sql(env, `INSERT INTO mcp_keys (id,app_key,name,secret_hash,generation,rules,updated)
      SELECT ?,app_key,?,?,?,?,? FROM apps WHERE app_key=? AND profile IS NOT NULL RETURNING id,name,rules,updated`,
    random(12), name, await digest(secret), random(12), JSON.stringify(rules), now(), app.app_key).first();
    if (!created) throw new HttpError(409, '飞书连接已更新，请刷新后重试');
    return json({ key: exportKey(env, created, secret) }, 201);
  }
  if (!id) throw new HttpError(405, '请求方式不支持');

  const owner = app.app_key;
  if (action === 'rotate' && request.method === 'POST') {
    const secret = 'fmk_' + random();
    const [changed] = await env.DB.batch([
      sql(env, `UPDATE mcp_keys SET secret_hash=?,generation=?,updated=? WHERE id=? AND app_key=?
        RETURNING id,name,rules,updated`, await digest(secret), random(12), now(), id, owner),
      sql(env, 'DELETE FROM oauth_codes WHERE resource=? AND app_key=?', mcpResource(env, { id }), owner),
      sql(env, 'DELETE FROM oauth_tokens WHERE resource=? AND app_key=?', mcpResource(env, { id }), owner),
    ]);
    const key = changed.results?.[0];
    if (!key) throw new HttpError(404, 'MCP Key 不存在');
    return json({ key: exportKey(env, key, secret) });
  }
  if (!action && request.method === 'PATCH') {
    const { name, rules } = rulesFrom(await readJson(request));
    const key = await sql(env, `UPDATE mcp_keys SET name=?,rules=?,updated=? WHERE id=? AND app_key=?
      RETURNING id,name,rules,updated`, name, JSON.stringify(rules), now(), id, owner).first();
    if (!key) throw new HttpError(404, 'MCP Key 不存在');
    return json({ key: exportKey(env, key) });
  }
  if (!action && request.method === 'DELETE') {
    const [removed] = await env.DB.batch([
      sql(env, 'DELETE FROM mcp_keys WHERE id=? AND app_key=?', id, owner),
      sql(env, 'DELETE FROM oauth_codes WHERE resource=? AND app_key=?', mcpResource(env, { id }), owner),
      sql(env, 'DELETE FROM oauth_tokens WHERE resource=? AND app_key=?', mcpResource(env, { id }), owner),
    ]);
    if (!removed.meta.changes) throw new HttpError(404, 'MCP Key 不存在');
    return json({ ok: true });
  }
  throw new HttpError(405, '请求方式不支持');
}

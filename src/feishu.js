import { digest, HttpError, json, list, now, random, readJson, redirect, safeList, scopeList, seal, sql, unique, unseal } from './core.js';
import { session } from './accounts.js';
import { authorizationBatches, knownIdentities } from './tools.js';

export const FEISHU = 'https://open.feishu.cn';
const TOKEN_PATH = '/open-apis/authen/v2/oauth/token';
const callbackPath = '/oauth/feishu/callback';
const tokenSalt = (app, slot) => app.app_key + ':' + slot;

export class FeishuError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export const appFor = (env, uid) => sql(env, 'SELECT * FROM apps WHERE uid=?', uid).first();
export const grantsFor = (env, app) => list(sql(env, 'SELECT * FROM grants WHERE app_key=? AND (expires>? OR refreshable=1)', app.app_key, now()));

async function feishu(path, { method = 'GET', token, data } = {}) {
  const headers = { Accept: 'application/json' };
  if (data !== undefined) headers['Content-Type'] = 'application/json';
  if (token) headers.Authorization = 'Bearer ' + token;
  let response;
  try {
    response = await fetch(FEISHU + path, {
      method, headers, redirect: 'manual', signal: AbortSignal.timeout(12000),
      body: data === undefined ? undefined : JSON.stringify(data),
    });
  } catch {
    throw new FeishuError('network', '无法连接飞书');
  }
  const value = await response.json().catch(() => ({}));
  if (!response.ok || value.code || value.error) {
    throw new FeishuError(value.code || value.error || response.status, '飞书未接受请求');
  }
  return value;
}

async function appSecret(env, app) {
  return unseal(env, app.secret, tokenSalt(app, 'secret'));
}

async function newTenantToken(appId, secret) {
  const value = await feishu('/open-apis/auth/v3/tenant_access_token/internal', {
    method: 'POST', data: { app_id: appId, app_secret: secret },
  });
  if (typeof value.tenant_access_token !== 'string' || !Number.isFinite(value.expire)) {
    throw new FeishuError('invalid', '飞书应用凭证无效');
  }
  return { token: value.tenant_access_token, expires: now() + value.expire };
}

async function tenantDiscovery(token) {
  const response = await feishu('/open-apis/application/v6/scopes', { token });
  if (!Array.isArray(response.data?.scopes)) throw new FeishuError('invalid', '飞书租户授权状态查询失败');
  return unique(response.data.scopes.filter((entry) => entry.grant_status === 1 &&
    typeof entry.scope_name === 'string' && scopeList(entry.scope_name).includes(entry.scope_name))
    .map((entry) => entry.scope_name));
}

// The scope status API does not distinguish user and tenant permissions.
// The application info API returns the configured scopes and their token_types.
async function applicationDiscovery(token, appId) {
  const response = await feishu('/open-apis/application/v6/applications/' + encodeURIComponent(appId) + '?lang=zh_cn', { token });
  const rows = response.data?.app?.scopes;
  if (!Array.isArray(rows)) throw new FeishuError('invalid', '飞书应用权限详情查询失败');
  const configured = new Map();
  for (const row of rows) {
    if (typeof row.scope !== 'string' || !scopeList(row.scope).includes(row.scope)) continue;
    const identities = configured.get(row.scope) || new Set();
    if (Array.isArray(row.token_types)) {
      for (const identity of row.token_types) {
        if (identity === 'user' || identity === 'tenant') identities.add(identity);
      }
    }
    configured.set(row.scope, identities);
  }
  return configured;
}

async function discoverPermissions(token, appId) {
  const [status, details] = await Promise.allSettled([tenantDiscovery(token), applicationDiscovery(token, appId)]);
  const granted = status.status === 'fulfilled' ? status.value : null;
  const configured = details.status === 'fulfilled' ? details.value : null;
  const supports = (scope, identity) => {
    const actual = configured?.get(scope);
    const inferred = knownIdentities(scope);
    return actual?.size ? actual.has(identity) : (!inferred.size || inferred.has(identity));
  };
  // User OAuth requests follow the configured user scopes, including user-only
  // scopes that do not appear in the tenant approval endpoint. Actual OAuth
  // grants are still taken exclusively from the token response.
  const user = configured !== null ? unique([...configured.keys()].filter((scope) => supports(scope, 'user'))) :
    granted?.filter((scope) => supports(scope, 'user')) ?? null;
  // An app scope is callable as tenant only after the tenant approval check.
  const tenant = granted?.filter((scope) => supports(scope, 'tenant')) ?? null;
  return { user, tenant };
}

export async function saveApplication(request, env, active) {
  const body = await readJson(request);
  const appId = String(body.appId || '').trim();
  const secret = typeof body.secret === 'string' ? body.secret.trim() : '';
  const scopes = scopeList(body.scopes);
  if (!/^cli_[\w-]{6,100}$/.test(appId) || secret.length < 8 || secret.length > 256) {
    throw new HttpError(400, '请检查 App ID 和 App Secret');
  }
  let tenant;
  try {
    tenant = await newTenantToken(appId, secret);
  } catch (error) {
    if (error.code === 'network') throw new HttpError(502, '无法连接飞书，请重试');
    throw new HttpError(400, '飞书应用凭证校验失败');
  }
  const discovered = await discoverPermissions(tenant.token, appId);
  const previous = await appFor(env, active.uid);
  const sameApp = previous?.app_id === appId;
  const app = { app_key: sameApp ? previous.app_key : random(24) };
  const encryptedSecret = await seal(env, secret, tokenSalt(app, 'secret'));
  const encryptedTenant = await seal(env, tenant.token, tokenSalt(app, 'tenant'));
  const requested = JSON.stringify(scopes);
  const granted = JSON.stringify(discovered.tenant ?? []);
  const checked = discovered.tenant !== null ? now() : 0;
  if (sameApp) {
    const saved = await sql(env, `UPDATE apps SET secret=?,requested=?,tenant_scopes=?,checked=?,tenant_token=?,tenant_expiry=?
      WHERE uid=? AND app_key=?`, encryptedSecret, requested, granted, checked, encryptedTenant,
    tenant.expires, active.uid, previous.app_key).run();
    if (!saved.meta.changes) throw new HttpError(409, '飞书连接已更新，请刷新后重试');
  } else {
    const [, saved] = await env.DB.batch([
      sql(env, 'DELETE FROM apps WHERE uid=? AND app_key=?', active.uid, previous?.app_key ?? ''),
      sql(env, `INSERT INTO apps (uid,app_key,app_id,secret,requested,tenant_scopes,checked,tenant_token,tenant_expiry)
        VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(uid) DO NOTHING`,
      active.uid, app.app_key, appId, encryptedSecret, requested, granted, checked, encryptedTenant, tenant.expires),
    ]);
    if (!saved.meta.changes) throw new HttpError(409, '飞书连接已更新，请刷新后重试');
  }
  return json({ ok: true });
}

export async function getTenantToken(env, app) {
  if (app.tenant_token && app.tenant_expiry > now() + 60) {
    return unseal(env, app.tenant_token, tokenSalt(app, 'tenant'));
  }
  const { token, expires } = await newTenantToken(app.app_id, await appSecret(env, app));
  const sealed = await seal(env, token, tokenSalt(app, 'tenant'));
  await sql(env, 'UPDATE apps SET tenant_token=?,tenant_expiry=? WHERE app_key=?', sealed, expires, app.app_key).run();
  return token;
}

export async function currentTenantScopes(env, app, force = false) {
  if (!force && app.checked > now() - 90) return safeList(app.tenant_scopes);
  try {
    const discovered = await discoverPermissions(await getTenantToken(env, app), app.app_id);
    if (discovered.tenant === null) return [];
    const scopes = discovered.tenant;
    await sql(env, 'UPDATE apps SET tenant_scopes=?,checked=? WHERE app_key=?', JSON.stringify(scopes), now(), app.app_key).run();
    return scopes;
  } catch {
    return [];
  }
}

async function authUrl(env, app, active, batches, completed) {
  const state = random();
  const verifier = random();
  const [batch, ...remaining] = batches;
  await sql(env, 'INSERT INTO upstream_states VALUES (?,?,?,?,?,?)', await digest(state), app.app_key, active.hash,
    verifier, JSON.stringify({ batch, remaining, completed }), now() + 600).run();
  const url = new URL('https://accounts.feishu.cn/open-apis/authen/v1/authorize');
  url.search = new URLSearchParams({
    client_id: app.app_id, redirect_uri: env.PUBLIC_ORIGIN + callbackPath, response_type: 'code',
    scope: [...batch, 'offline_access'].join(' '), state, code_challenge: await digest(verifier),
    code_challenge_method: 'S256', prompt: 'consent',
  });
  return url.toString();
}

export async function beginFeishu(env, app, active) {
  if (!app) throw new HttpError(409, '请先保存飞书应用');
  const explicit = safeList(app.requested);
  const discovered = explicit.length ? null : await discoverPermissions(await getTenantToken(env, app), app.app_id);
  if (!explicit.length && discovered.user === null) {
    throw new HttpError(502, '飞书权限自动发现失败，请检查应用是否发布，或在用户授权范围中填写已开通的 scope');
  }
  const scopes = explicit.length ? explicit : discovered.user;
  return json({ url: await authUrl(env, app, active, authorizationBatches(scopes), []) });
}

function packToken(value) {
  if (typeof value.access_token !== 'string' || !Number.isFinite(value.expires_in)) {
    throw new FeishuError('invalid', '飞书返回的授权凭证无效');
  }
  return { access: value.access_token, refresh: value.refresh_token || '', expires: now() + value.expires_in,
    scopes: value.scope === undefined ? undefined : scopeList(value.scope) };
}

export async function finishFeishu(request, env, url) {
  const active = await session(request, env);
  const state = url.searchParams.get('state');
  const dashboard = (status) => redirect(env.WEB_ORIGIN + '/?feishu=' + status);
  if (!active || !state || state.length !== 43) return dashboard('state');
  const row = await sql(env, 'DELETE FROM upstream_states WHERE hash=? AND session=? AND expires>? RETURNING *',
    await digest(state), active.hash, now()).first();
  if (!row) return dashboard('state');
  const app = await appFor(env, active.uid);
  if (!app || app.app_key !== row.app_key) return dashboard('state');
  const code = url.searchParams.get('code');
  if (!code || url.searchParams.has('error')) return dashboard('denied');
  const { batch, remaining, completed } = JSON.parse(row.scopes);
  try {
    const value = packToken(await feishu(TOKEN_PATH, {
      method: 'POST',
      data: { grant_type: 'authorization_code', client_id: app.app_id, client_secret: await appSecret(env, app),
        code, redirect_uri: env.PUBLIC_ORIGIN + callbackPath, code_verifier: row.verifier },
    }));
    const profile = (await feishu('/open-apis/authen/v1/user_info', { token: value.access })).data;
    if (typeof profile?.open_id !== 'string') return dashboard('failed');
    const current = await appFor(env, active.uid);
    if (current?.app_key !== app.app_key) return dashboard('state');
    const existing = current.profile && JSON.parse(current.profile);
    if (existing && existing.openId !== profile.open_id) return dashboard('different');
    const normalized = JSON.stringify({ openId: profile.open_id, name: profile.name || profile.open_id });
    const slot = await digest(batch.join(' '));
    const encrypted = await seal(env, { access: value.access, refresh: value.refresh }, tokenSalt(app, slot));
    const slots = [...completed, slot];
    const updates = [
      sql(env, `UPDATE apps SET profile=? WHERE app_key=? AND (profile IS NULL OR json_extract(profile,'$.openId')=?)`,
        normalized, app.app_key, profile.open_id),
      sql(env, `INSERT INTO grants (app_key,slot,scopes,token,expires,refreshable)
        SELECT ?,?,?,?,?,? FROM apps WHERE app_key=? AND json_extract(profile,'$.openId')=?
        ON CONFLICT(app_key,slot) DO UPDATE SET scopes=excluded.scopes,token=excluded.token,
          expires=excluded.expires,refreshable=excluded.refreshable,lock=NULL,lock_until=0`,
      app.app_key, slot, JSON.stringify(value.scopes ?? []), encrypted, value.expires, Number(Boolean(value.refresh)),
      app.app_key, profile.open_id),
    ];
    if (!remaining.length) {
      updates.push(sql(env, `DELETE FROM grants WHERE app_key=? AND slot NOT IN (SELECT value FROM json_each(?))
        AND EXISTS (SELECT 1 FROM apps WHERE app_key=? AND json_extract(profile,'$.openId')=?)`,
      app.app_key, JSON.stringify(slots), app.app_key, profile.open_id));
    }
    const [, saved] = await env.DB.batch(updates);
    if (!saved.meta.changes) return dashboard('different');
    if (remaining.length) return redirect(await authUrl(env, app, active, remaining, slots));
    return dashboard('connected');
  } catch {
    return dashboard('failed');
  }
}

export async function getUserToken(env, app, grant) {
  for (let attempt = 0; attempt < 6; attempt++) {
    if (!grant) throw new HttpError(409, '请重新授权飞书账户');
    if (grant.expires > now() + 30) return (await unseal(env, grant.token, tokenSalt(app, grant.slot))).access;
    if (!grant.refreshable) throw new HttpError(409, '请重新授权飞书账户');
    const lock = random(12);
    const claimed = await sql(env, `UPDATE grants SET lock=?,lock_until=?
      WHERE app_key=? AND slot=? AND token=? AND lock_until<=? RETURNING slot`,
    lock, now() + 35, app.app_key, grant.slot, grant.token, now()).first();
    if (claimed) {
      try {
        const old = await unseal(env, grant.token, tokenSalt(app, grant.slot));
        const value = packToken(await feishu(TOKEN_PATH, {
          method: 'POST', data: { grant_type: 'refresh_token', client_id: app.app_id,
            client_secret: await appSecret(env, app), refresh_token: old.refresh },
        }));
        const changed = await sql(env, `UPDATE grants SET token=?,expires=?,scopes=?,refreshable=?,lock=NULL,lock_until=0
          WHERE app_key=? AND slot=? AND lock=?`, await seal(env, { access: value.access, refresh: value.refresh }, tokenSalt(app, grant.slot)),
        value.expires, JSON.stringify(value.scopes ?? safeList(grant.scopes)), Number(Boolean(value.refresh)), app.app_key, grant.slot, lock).run();
        if (changed.meta.changes) return value.access;
      } catch (error) {
        const terminal = ['invalid_grant', 20026, 20064, 20065, 20066, 20067, 20068, 20072, 20073, 20074].includes(error.code);
        await sql(env, 'UPDATE grants SET refreshable=?,lock=NULL,lock_until=0 WHERE app_key=? AND slot=? AND lock=?',
          Number(!terminal), app.app_key, grant.slot, lock).run();
        throw new HttpError(terminal ? 409 : 502, terminal ? '请重新授权飞书账户' : '飞书授权续期失败，请稍后重试');
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 90 * (attempt + 1)));
    grant = await sql(env, 'SELECT * FROM grants WHERE app_key=? AND slot=?', app.app_key, grant.slot).first();
  }
  throw new HttpError(503, '飞书授权正在续期，请重试');
}

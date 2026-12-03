import catalog from './catalog.json' with { type: 'json' };
import published from './scopes.json' with { type: 'json' };
import { getTenantToken, getUserToken, FEISHU } from './feishu.js';
import { HttpError, obj, safeList, textBody } from './core.js';
import { attachmentTools } from './attachment-tools.js';

const definitions = [...catalog, ...attachmentTools];
const byName = new Map(definitions.map((tool) => [tool.name, tool]));
export const namedTool = (name) => byName.has(name);
const identities = new Map();
const officialIdentities = new Map();
for (const [identity, scopes] of Object.entries(published)) {
  for (const scope of scopes) {
    if (!officialIdentities.has(scope)) officialIdentities.set(scope, new Set());
    officialIdentities.get(scope).add(identity);
  }
}
for (const tool of definitions) {
  for (const scope of [...tool.scopes, ...tool.requiredScopes]) {
    if (!identities.has(scope)) identities.set(scope, new Set());
    const supported = /send_as_bot$/.test(scope) ? ['tenant'] : /[.:]send_as_user$/.test(scope) ? ['user'] : tool.identities;
    for (const identity of supported) identities.get(scope).add(identity);
  }
}

export const knownIdentities = (scope) => officialIdentities.get(scope) || identities.get(scope) || new Set();

export function authorizationBatches(scopes) {
  const limit = 49;
  const outstanding = new Set(scopes);
  const batches = [];
  const requiredGroups = catalog.map((tool) => tool.requiredScopes).filter(
    (required) => required.length > 1 && required.every((scope) => outstanding.has(scope)),
  );
  for (const required of requiredGroups) {
    if (batches.some((batch) => required.every((scope) => batch.includes(scope)))) continue;
    batches.push([...required]);
    for (const scope of required) outstanding.delete(scope);
  }
  for (const scope of outstanding) {
    let batch = batches.find((group) => group.length < limit);
    if (!batch) {
      batch = [];
      batches.push(batch);
    }
    batch.push(scope);
  }
  return batches.length ? batches : [[]];
}

function allowed(tool, scopes, identity) {
  if (!tool.identities.includes(identity)) return false;
  if (tool.requiredScopes.length) return tool.requiredScopes.every((scope) => scopes.includes(scope));
  // The credential's actual identity and granted scope are authoritative.
  // Static identity metadata is only a discovery fallback, not an extra veto.
  return tool.scopes.some((scope) => scopes.includes(scope));
}

const rawTool = {
  name: 'feishu_openapi_call',
  description: '调用未收录为独立工具的飞书 OpenAPI。使用接口文档中的 HTTP 方法、路径、参数及调用身份。',
  inputSchema: { type: 'object', required: ['method', 'path', 'identity'], additionalProperties: false,
    properties: {
      method: { type: 'string', enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] },
      path: { type: 'string', description: '已填入路径参数的 /open-apis/ 路径，不含查询字符串' },
      identity: { type: 'string', enum: ['user', 'tenant'] },
      scopes: { type: 'array', items: { type: 'string' }, description: '飞书接口要求的用户权限，分批授权时用于选择凭证' },
      query: { type: 'object' },
      data: { type: 'object' },
      files: { type: 'object', additionalProperties: { type: 'object', required: ['filename', 'base64'],
        properties: { filename: { type: 'string' }, base64: { type: 'string' } } } },
    },
  },
  annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
};

export function capabilitySet(grants, scopes) {
  return {
    user: grants.map((grant) => ({ ...grant, scopeNames: safeList(grant.scopes) })),
    tenant: scopes,
  };
}

function availableIdentities(tool, access) {
  return [
    ...access.user.some((grant) => allowed(tool, grant.scopeNames, 'user')) ? ['user'] : [],
    ...allowed(tool, access.tenant, 'tenant') ? ['tenant'] : [],
  ];
}

export function toolList(access, addRaw = true) {
  const tools = [];
  for (const tool of definitions) {
    const allowedAs = availableIdentities(tool, access);
    if (!allowedAs.length) continue;
    const properties = { ...tool.inputSchema.properties };
    properties.identity = { ...properties.identity, enum: allowedAs };
    tools.push({
      name: tool.name, description: tool.description, inputSchema: { ...tool.inputSchema, properties },
      annotations: { readOnlyHint: tool.read, destructiveHint: tool.destructive ?? !tool.read, openWorldHint: true },
      ...(tool.title ? { title: tool.title } : {}),
      ...(tool.meta ? { _meta: tool.meta } : {}),
    });
  }
  const canUseUser = access.user.some((grant) => grant.scopeNames.length);
  if (addRaw && (canUseUser || access.tenant.length)) {
    const config = { ...rawTool.inputSchema.properties };
    config.identity = { ...config.identity, enum: [...canUseUser ? ['user'] : [], ...access.tenant.length ? ['tenant'] : []] };
    tools.push({ ...rawTool, inputSchema: { ...rawTool.inputSchema, properties: config } });
  }
  return tools;
}

export function apiUrl(path, query) {
  if (typeof path !== 'string' || path.length > 1600 || !path.startsWith('/open-apis/')
    || /[?#\\]/.test(path)) throw new HttpError(400, '飞书 API 路径无效');
  const parts = path.slice('/open-apis/'.length).split('/');
  if (parts.length < 2 || /^(auth|authen)$/i.test(parts[0])) throw new HttpError(400, '飞书 API 路径无效');
  for (const part of parts) {
    let decoded;
    try { decoded = decodeURIComponent(part); } catch { throw new HttpError(400, '飞书 API 路径无效'); }
    if (!decoded || /^[.]{1,2}$/.test(decoded) || /[\\/%\u0000-\u0020\u007f]/.test(decoded)) {
      throw new HttpError(400, '飞书 API 路径无效');
    }
  }
  if (/^(auth|authen)$/i.test(decodeURIComponent(parts[0]))) throw new HttpError(400, '飞书 API 路径无效');
  const url = new URL(FEISHU + path);
  for (const [key, value] of Object.entries(query || {})) {
    for (const item of Array.isArray(value) ? value : [value]) {
      if (item === null || !['string', 'boolean', 'number'].includes(typeof item)) {
        throw new HttpError(400, '查询参数必须为标量或数组');
      }
      url.searchParams.append(key, String(item));
    }
  }
  return url;
}

function fillPath(template, input) {
  return template.replace(/\{([^}]+)\}/g, (_, name) => {
    const value = input?.[name];
    if (typeof value !== 'string' && typeof value !== 'number') throw new HttpError(400, '缺少路径参数 ' + name);
    return encodeURIComponent(String(value));
  });
}

function attach(form, key, value) {
  if (!obj(value) || typeof value.filename !== 'string' || value.filename.length > 240
    || typeof value.base64 !== 'string' || value.base64.length > 2800000) throw new HttpError(400, '文件参数格式无效');
  let bytes;
  try { bytes = Uint8Array.from(atob(value.base64), (byte) => byte.charCodeAt(0)); }
  catch { throw new HttpError(400, '文件参数格式无效'); }
  form.append(key, new Blob([bytes]), value.filename);
}

function outgoing(args, fields, hasBody) {
  const data = args.data ?? {};
  if (!hasBody) return {};
  const files = { ...(args.files ?? {}) };
  for (const name of fields) if (Object.hasOwn(data, name)) files[name] = data[name];
  if (Object.keys(files).length) {
    const body = new FormData();
    for (const [key, value] of Object.entries(data)) {
      if (!Object.hasOwn(files, key)) body.append(key, typeof value === 'string' ? value : JSON.stringify(value));
    }
    for (const [key, value] of Object.entries(files)) attach(body, key, value);
    return { body };
  }
  return { body: JSON.stringify(data), type: 'application/json; charset=utf-8' };
}

async function encodeMedia(response) {
  const cap = 384 * 1024;
  if (Number(response.headers.get('Content-Length')) > cap) throw new HttpError(413, '文件超过单次返回大小');
  const reader = response.body?.getReader();
  if (!reader) return '';
  const chunks = [];
  let size = 0;
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > cap) {
      await reader.cancel();
      throw new HttpError(413, '文件超过单次返回大小');
    }
    for (let offset = 0; offset < value.length; offset += 8192) {
      chunks.push(String.fromCharCode(...value.subarray(offset, offset + 8192)));
    }
  }
  return btoa(chunks.join(''));
}

export async function invokeTool(env, app, access, name, args) {
  const raw = name === rawTool.name;
  const tool = byName.get(name);
  if ((!raw && !tool) || !obj(args)) throw new HttpError(400, '工具或参数无效');
  let definition = tool;
  let method, url;
  if (!tool?.handler) {
    for (const key of ['query', 'data', 'files', ...(raw ? [] : ['path'])]) {
      if (args[key] !== undefined && !obj(args[key])) throw new HttpError(400, '参数格式无效');
    }
    method = raw ? args.method : tool.method;
    if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) throw new HttpError(400, 'HTTP 方法无效');
    url = apiUrl(raw ? args.path : fillPath(tool.path, args.path), args.query);
    if (raw) {
      const parts = url.pathname.split('/');
      definition = catalog.find((entry) => {
        const template = entry.path.split('/');
        return entry.method === method && template.length === parts.length &&
          template.every((part, i) => part.startsWith('{') || part === parts[i]);
      });
    }
  }
  const userGrants = access.user.filter((grant) => definition ? allowed(definition, grant.scopeNames, 'user') :
    grant.scopeNames.length && (!Array.isArray(args.scopes) || args.scopes.every((scope) => grant.scopeNames.includes(scope))));
  const tenantAllowed = definition ? allowed(definition, access.tenant, 'tenant') : Boolean(access.tenant.length);
  const identity = args.identity || (!raw && (userGrants.length ? 'user' : 'tenant'));
  let token;
  if (identity === 'user' && userGrants.length) {
    if (raw && !definition && userGrants.length > 1 && !args.scopes?.length) {
      throw new HttpError(400, '请选择该接口所需的飞书权限');
    }
    token = await getUserToken(env, app, userGrants.sort((a, b) => b.expires - a.expires)[0]);
  } else if (identity === 'tenant' && tenantAllowed) {
    token = await getTenantToken(env, app);
  } else {
    throw new HttpError(403, '该调用身份尚未获得飞书权限');
  }
  if (tool?.handler) {
    const result = await tool.handler(args, token, identity);
    return {
      structuredContent: result,
      content: [{ type: 'text', text: JSON.stringify(result) }],
      ...(result.status === 'failed' ? { isError: true } : {}),
    };
  }
  const { body, type } = outgoing(args, definition?.multipart || [], method !== 'GET' && (method !== 'DELETE' || args.data !== undefined));
  const headers = { Authorization: 'Bearer ' + token };
  if (type) headers['Content-Type'] = type;
  const response = await fetch(url, { method, headers, body, redirect: 'manual', signal: AbortSignal.timeout(20000) });
  const contentType = response.headers.get('Content-Type') || '';
  if (contentType.includes('json')) {
    const result = JSON.parse(await textBody(response, 1500000));
    return { content: [{ type: 'text', text: JSON.stringify(result) }],
      ...(!response.ok || (result.code !== undefined && result.code !== 0) ? { isError: true } : {}) };
  }
  if (!response.ok) throw new HttpError(502, '飞书返回 HTTP ' + response.status);
  const contents = contentType.startsWith('text/') ? await textBody(response, 384 * 1024) : JSON.stringify({
    contentType: contentType.split(';')[0] || 'application/octet-stream', base64: await encodeMedia(response),
  });
  return { content: [{ type: 'text', text: contents }] };
}

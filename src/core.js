export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export const json = (value, status = 200, headers = {}) => Response.json(value, {
  status, headers: { 'Cache-Control': 'no-store', ...headers },
});
export const now = () => Math.floor(Date.now() / 1000);
export const sql = (env, query, ...values) => env.DB.prepare(query).bind(...values);
export const list = async (statement) => (await statement.all()).results;
export const safeList = (value) => JSON.parse(value || '[]');
export const obj = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
export const unique = (values) => [...new Set(values)].sort();
export const scopeList = (value) => unique(String(value ?? '').split(/[\s,]+/).filter(
  (scope) => /^(?:[a-zA-Z0-9_.-]+:)+[a-zA-Z0-9_.-]+$/.test(scope),
));
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const utf8 = (value) => encoder.encode(value);

export function b64(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

export function unb64(value) {
  return Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), (char) => char.charCodeAt(0));
}

export const random = (size = 32) => b64(crypto.getRandomValues(new Uint8Array(size)));
export const digest = async (value) => b64(await crypto.subtle.digest('SHA-256', utf8(value)));

export function equal(left, right) {
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  let diff = left.length ^ right.length;
  for (let i = 0; i < Math.max(left.length, right.length); i++) {
    diff |= (left.charCodeAt(i) || 0) ^ (right.charCodeAt(i) || 0);
  }
  return diff === 0;
}

async function encryptionKey(env) {
  return crypto.subtle.importKey('raw', unb64(env.DATA_KEY), 'AES-GCM', false, ['encrypt', 'decrypt']);
}

export async function seal(env, value, context) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: utf8(context) }, await encryptionKey(env), utf8(JSON.stringify(value)),
  );
  return b64(iv) + '.' + b64(encrypted);
}

export async function unseal(env, value, context) {
  const [iv, data] = value.split('.').map(unb64);
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: utf8(context) }, await encryptionKey(env), data,
  );
  return JSON.parse(decoder.decode(decrypted));
}

export async function textBody(request, max = 65536) {
  if (!request.body) return '';
  const reader = request.body.getReader();
  const stream = new TextDecoder();
  let size = 0;
  let result = '';
  while (true) {
    const { done, value } = await reader.read();
    if (done) return result + stream.decode();
    size += value.byteLength;
    if (size > max) {
      await reader.cancel();
      throw new HttpError(413, '请求内容过大');
    }
    result += stream.decode(value, { stream: true });
  }
}

export async function readJson(request, max) {
  if (request.headers.get('content-type')?.split(';')[0].trim() !== 'application/json') {
    throw new HttpError(415, '请求格式错误');
  }
  try {
    const data = JSON.parse(await textBody(request, max));
    if (!obj(data)) throw new Error();
    return data;
  } catch (error) {
    if (error instanceof HttpError) throw error;
    throw new HttpError(400, '请求格式错误');
  }
}

export async function rate(env, key, max, seconds) {
  const n = now();
  const row = await sql(env, `INSERT INTO attempts (key,count,expires) VALUES (?,1,?)
    ON CONFLICT(key) DO UPDATE SET
      count=CASE WHEN expires<=? THEN 1 ELSE count+1 END,
      expires=CASE WHEN expires<=? THEN excluded.expires ELSE expires END RETURNING count`,
  key, n + seconds, n, n).first();
  if (row.count > max) throw new HttpError(429, '请求过于频繁，请稍后重试');
}

export function cookie(request, name) {
  return request.headers.get('Cookie')?.split(';').map((value) => value.trim())
    .find((value) => value.startsWith(name + '='))?.slice(name.length + 1);
}

export const headerCookie = (name, value, ttl, secure = true) =>
  `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${ttl}${secure ? '; Secure' : ''}`;

export function sameOrigin(request, env) {
  if (request.headers.get('Origin') !== env.WEB_ORIGIN) throw new HttpError(403, '请求来源无效');
}

export const redirect = (location, headers = {}) => new Response(null, {
  status: 303, headers: { Location: location, 'Cache-Control': 'no-store', ...headers },
});

export const h = (value) => String(value).replace(/[&<>"']/g, (c) => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
})[c]);

export function securityHeaders(response, isPublic = true) {
  const headers = new Headers(response.headers);
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('X-Frame-Options', 'DENY');
  if (!headers.has('Referrer-Policy')) headers.set('Referrer-Policy', 'no-referrer');
  headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (!headers.has('Content-Security-Policy')) headers.set('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
  if (isPublic) headers.set('Strict-Transport-Security', 'max-age=31536000');
  return new Response(response.body, { status: response.status, headers });
}

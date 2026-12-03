import { cookie, digest, equal, HttpError, headerCookie, json, now, random, rate, readJson, sql, unb64, b64 } from './core.js';

export const ADMIN = 'wangling';
const SESSION = 'feishu_session';
const SESSION_TTL = 43200;
const ITERATIONS = 100000;
const usernamePattern = /^[a-z][a-z0-9_.-]{2,39}$/;

function userName(value) {
  if (typeof value !== 'string' || !usernamePattern.test(value)) throw new HttpError(400, '用户名格式不正确');
  return value;
}

function passwordValue(value) {
  if (typeof value !== 'string' || !value.length || value.length > 256) throw new HttpError(400, '密码格式不正确');
  return value;
}

async function passwordHash(env, password, salt) {
  const pepper = unb64(await digest('local-password:' + env.DATA_KEY));
  const signing = await crypto.subtle.importKey('raw', pepper, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const material = await crypto.subtle.sign('HMAC', signing, new TextEncoder().encode(password));
  const key = await crypto.subtle.importKey('raw', material, 'PBKDF2', false, ['deriveBits']);
  const hash = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: unb64(salt), iterations: ITERATIONS }, key, 256,
  );
  return salt + '.' + b64(hash);
}

export async function accountEpoch(env, uid) {
  if (uid === ADMIN) return env.ADMIN_PASSWORD ? digest('root:' + env.ADMIN_PASSWORD) : null;
  const account = await sql(env, 'SELECT password FROM users WHERE name=? AND enabled=1', uid).first();
  return account ? digest('user:' + account.password) : null;
}

export async function session(request, env) {
  const token = cookie(request, SESSION);
  if (!token || !/^[\w-]{43}$/.test(token)) return null;
  const hash = await digest(token);
  const row = await sql(env, 'SELECT * FROM sessions WHERE hash=? AND expires>?', hash, now()).first();
  if (!row || !equal(await accountEpoch(env, row.uid), row.epoch)) return null;
  return row;
}

export const secureCookie = (env) => env.PUBLIC_ORIGIN.startsWith('https:');

export async function login(request, env) {
  const body = await readJson(request);
  const uid = userName(body.username);
  const password = passwordValue(body.password);
  const ip = await digest(request.headers.get('CF-Connecting-IP') || 'local');
  await rate(env, 'login:' + ip, 30, 600);
  await rate(env, 'login:' + ip + ':' + uid, 10, 600);
  let valid;
  let epoch;
  if (uid === ADMIN) {
    valid = Boolean(env.ADMIN_PASSWORD) && equal(await digest(password), await digest(env.ADMIN_PASSWORD));
    epoch = await accountEpoch(env, uid);
  } else {
    const account = await sql(env, 'SELECT password FROM users WHERE name=? AND enabled=1', uid).first();
    const expected = account?.password || 'AAAAAAAAAAAAAAAAAAAAAA.invalid';
    valid = equal(await passwordHash(env, password, expected.split('.')[0]), expected);
    epoch = account ? await digest('user:' + expected) : null;
  }
  if (!valid) throw new HttpError(401, '用户名或密码错误');
  const token = random();
  await sql(env, 'INSERT INTO sessions VALUES (?,?,?,?)', await digest(token), uid, epoch, now() + SESSION_TTL).run();
  return json({ username: uid, admin: uid === ADMIN }, 200, {
    'Set-Cookie': headerCookie(SESSION, token, SESSION_TTL, secureCookie(env)),
  });
}

export async function logout(request, env) {
  const active = await session(request, env);
  if (active) await sql(env, 'DELETE FROM sessions WHERE hash=?', active.hash).run();
  return json({ ok: true }, 200, { 'Set-Cookie': headerCookie(SESSION, '', 0, secureCookie(env)) });
}

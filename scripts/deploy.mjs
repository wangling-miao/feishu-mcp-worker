import { randomBytes } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

const account = process.env.CLOUDFLARE_ACCOUNT_ID;
const token = process.env.CLOUDFLARE_API_TOKEN;
const zone = process.env.CLOUDFLARE_ZONE_ID;
const name = process.env.FEISHU_PROJECT_NAME || 'feishu-mcp';
if (!account || !token || !zone) throw new Error('Set CLOUDFLARE_ACCOUNT_ID, CLOUDFLARE_API_TOKEN and CLOUDFLARE_ZONE_ID');

function httpsOrigin(variable) {
  const url = new URL(process.env[variable] || 'about:blank');
  if (url.protocol !== 'https:' || url.port || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new Error(`Set ${variable} to an HTTPS origin without a path`);
  }
  return url;
}

const web = httpsOrigin('WEB_ORIGIN');
const api = httpsOrigin('PUBLIC_ORIGIN');
if (!/^[a-z0-9][a-z0-9-]{1,49}$/.test(name) || web.hostname === api.hostname) {
  throw new Error('Set a valid project name and two different HTTPS domains');
}
const built = spawnSync(process.execPath, ['scripts/build.mjs'], { stdio: 'inherit' });
if (built.status !== 0) throw new Error('Build failed');

const endpoint = 'https://api.cloudflare.com/client/v4';
const base = '/accounts/' + account;
const workerPath = base + '/workers/scripts/' + name;
async function request(method, path, body, allowMissing = false) {
  const headers = { Authorization: 'Bearer ' + token };
  if (!(body instanceof FormData) && body !== undefined) headers['Content-Type'] = 'application/json';
  const response = await fetch(endpoint + path, { method, headers,
    body: body instanceof FormData ? body : body === undefined ? undefined : JSON.stringify(body),
  });
  if (allowMissing && response.status === 404) return null;
  const value = await response.json();
  if (!response.ok || !value.success) {
    throw new Error(`${method} ${path}: ${response.status} ${(value.errors || []).map((error) => error.code + ' ' + error.message).join(', ')}`);
  }
  return value.result;
}

const workerDomains = await request('GET', base + '/workers/domains?hostname=' + api.hostname);
const workerDomain = workerDomains.find((domain) => domain.hostname === api.hostname);
if (workerDomain && workerDomain.service !== name) throw new Error('Worker hostname belongs to another service');

const matching = await request('GET', base + '/d1/database?name=' + name);
const db = matching.find((candidate) => candidate.name === name) ||
  await request('POST', base + '/d1/database', { name });
const dbId = db.uuid || db.id;
const ddl = await readFile('src/schema.sql', 'utf8');
await request('POST', base + '/d1/database/' + dbId + '/query', { sql: ddl });

const bindingList = await request('GET', workerPath + '/secrets', undefined, true);
const bindings = [
  { name: 'DB', type: 'd1', id: dbId },
  { name: 'PUBLIC_ORIGIN', type: 'plain_text', text: api.origin },
  { name: 'WEB_ORIGIN', type: 'plain_text', text: web.origin },
];
const metadata = { main_module: 'worker.js', compatibility_date: '2025-11-25', bindings };
let passwordFile;
if (bindingList) {
  if (!['ADMIN_PASSWORD', 'DATA_KEY'].every((binding) => bindingList.some(({ name }) => name === binding))) {
    throw new Error('Existing Worker is missing its secret bindings');
  }
  metadata.keep_bindings = ['secret_text'];
} else {
  const password = randomBytes(32).toString('base64url');
  passwordFile = process.env.FEISHU_BOOTSTRAP_PATH || join(tmpdir(), name + '-initial-' + randomBytes(8).toString('hex') + '.txt');
  await writeFile(passwordFile, 'wangling\n' + password + '\n', { mode: 0o600, flag: 'wx' });
  console.log('Initial administrator credential file: ' + passwordFile);
  bindings.push(
    { name: 'ADMIN_PASSWORD', type: 'secret_text', text: password },
    { name: 'DATA_KEY', type: 'secret_text', text: randomBytes(32).toString('base64url') },
  );
}
const worker = new FormData();
worker.append('metadata', new Blob([JSON.stringify(metadata)], { type: 'application/json' }));
worker.append('worker.js', new Blob([await readFile('dist/worker.js')], { type: 'application/javascript+module' }), 'worker.js');
await request('PUT', workerPath, worker);
await request('PUT', workerPath + '/schedules', [{ cron: '23 * * * *' }]);
await request('POST', workerPath + '/subdomain', { enabled: false, previews_enabled: false });
if (!workerDomain) await request('PUT', base + '/workers/domains', {
  hostname: api.hostname, service: name, zone_id: zone, environment: 'production', previews_enabled: false,
});

console.log('Worker: ' + api.origin);
console.log('Feishu OAuth callback: ' + api.origin + '/oauth/feishu/callback');
console.log('Pages origin: ' + web.origin);

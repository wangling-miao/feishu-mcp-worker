import assert from 'node:assert/strict';
import { createHmac, pbkdf2Sync } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import worker from '../src/worker.js';
import { digest, random } from '../src/core.js';

const api = 'https://feishu-worker.example.com';
const web = 'https://feishu.example.com';
const callback = 'https://chatgpt.com/connector/oauth/callback';
const password = random();

function database() {
  const db = new DatabaseSync(':memory:');
  return {
    db,
    prepare(query) {
      return {
        bind(...args) {
          const stmt = db.prepare(query);
          return {
            first: async () => stmt.get(...args) ?? null,
            all: async () => ({ results: stmt.all(...args) }),
            run: async () => {
              if (/\bRETURNING\b/.test(query)) {
                const results = stmt.all(...args);
                return { results, meta: { changes: results.length } };
              }
              return { meta: { changes: stmt.run(...args).changes } };
            },
          };
        },
      };
    },
    async batch(queries) {
      db.exec('BEGIN');
      try {
        const result = [];
        for (const statement of queries) result.push(await statement.run());
        db.exec('COMMIT');
        return result;
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    },
  };
}

test('Pages, Feishu and MCP OAuth integration', async (t) => {
  const env = { PUBLIC_ORIGIN: api, WEB_ORIGIN: web, DATA_KEY: random(), ADMIN_PASSWORD: password, DB: database() };
  env.DB.db.exec(await readFile(new URL('../src/schema.sql', import.meta.url), 'utf8'));
  let grantScopes = ['base:record:read', 'base:table:read', 'wiki:wiki:readonly'];
  const userOnly = ['wiki:wiki:readonly', 'wiki:space:retrieve', 'docx:document:readonly'];
  const userGrant = ['base:record:read', ...userOnly, 'offline_access'].join(' ');
  let riskyCalls = 0;
  let refreshes = 0;
  t.mock.method(globalThis, 'fetch', async (input, init) => {
    const url = new URL(input);
    assert.equal(url.origin, 'https://open.feishu.cn');
    switch (url.pathname) {
      case '/open-apis/auth/v3/tenant_access_token/internal':
        return Response.json({ code: 0, tenant_access_token: 'test-tenant', expire: 7200 });
      case '/open-apis/application/v6/scopes':
        return Response.json({ code: 0, data: { scopes: grantScopes.map(scope_name => ({ scope_name, grant_status: 1 })) } });
      case '/open-apis/application/v6/applications/cli_example123':
      case '/open-apis/application/v6/applications/cli_replacement123':
        assert.equal(url.searchParams.get('lang'), 'zh_cn');
        return Response.json({ code: 0, data: { app: { scopes: [
          ...grantScopes.filter(scope => !userOnly.includes(scope)).map(scope => ({ scope, token_types: ['user', 'tenant'] })),
          ...userOnly.map(scope => ({ scope, token_types: ['user'] })),
          { scope: 'wiki:node:create', token_types: ['tenant'] },
        ] } } });
      case '/open-apis/authen/v2/oauth/token': {
        const request = JSON.parse(init.body);
        if (request.grant_type === 'refresh_token') refreshes++;
        return Response.json({ access_token: 'test-user', expires_in: 7200, refresh_token: 'test-refresh',
          scope: userGrant });
      }
      case '/open-apis/authen/v1/user_info':
        return Response.json({ code: 0, data: { name: '飞书测试', open_id: 'ou_test' } });
      case '/open-apis/wiki/v2/spaces':
        assert.equal(init.headers.Authorization, 'Bearer test-user');
        return Response.json({ code: 0, data: { items: [{ space_id: 'space_1', name: '测试知识库' }], has_more: false } });
      case '/open-apis/wiki/v2/spaces/get_node':
        assert.equal(init.headers.Authorization, 'Bearer test-user');
        assert.equal(url.searchParams.get('token'), 'wiki_1');
        return Response.json({ code: 0, data: { node: { obj_token: 'doc_1', obj_type: 'docx' } } });
      case '/open-apis/docx/v1/documents/doc_1/raw_content':
        assert.equal(init.headers.Authorization, 'Bearer test-user');
        return Response.json({ code: 0, data: { content: '知识库正文测试' } });
      case '/open-apis/bitable/v1/apps/app_1/tables/tbl_1/records':
        if (init.method !== 'GET') {
          riskyCalls++;
          assert.equal(init.headers.Authorization, 'Bearer test-tenant');
        } else {
          assert.equal(init.headers.Authorization, 'Bearer test-user');
        }
        return Response.json({ code: 0, data: { items: [] } });
      default:
        throw new Error('Unexpected upstream URL: ' + url);
    }
  });

  const request = (path, { method = 'GET', data, cookie, origin, token, form } = {}) => {
    const headers = {};
    if (cookie) headers.Cookie = cookie;
    if (origin) headers.Origin = origin;
    if (token) headers.Authorization = 'Bearer ' + token;
    if (data) headers['Content-Type'] = 'application/json';
    if (form) headers['Content-Type'] = 'application/x-www-form-urlencoded';
    return worker.fetch(new Request(api + path, {
      method, headers, body: data ? JSON.stringify(data) : form ? new URLSearchParams(form).toString() : undefined,
    }), env);
  };

  assert.equal((await request('/api/session', { origin: 'https://other.example.com' })).status, 403);
  const preflight = await request('/api/session', { method: 'OPTIONS', origin: web });
  assert.equal(preflight.status, 204);
  assert.equal(preflight.headers.get('access-control-allow-origin'), web);
  const denied = await request('/mcp');
  assert.equal(denied.status, 401);
  assert.match(denied.headers.get('www-authenticate'), /oauth-protected-resource\/mcp/);

  const signedIn = await request('/api/session', { method: 'POST', data: { username: 'wangling', password }, origin: web });
  assert.equal(signedIn.status, 200);
  const cookie = signedIn.headers.get('set-cookie').split(';')[0];
  const memberPassword = random();
  assert.equal((await request('/api/users', { method: 'POST', origin: web, cookie,
    data: { username: 'tester', password: memberPassword } })).status, 404);
  assert.equal(env.DB.db.prepare('SELECT count(*) AS count FROM users').get().count, 0);

  // Verify existing installations with legacy users still honor their login and ownership.
  const salt = random(16);
  const pepper = Buffer.from(await digest('local-password:' + env.DATA_KEY), 'base64url');
  const material = createHmac('sha256', pepper).update(memberPassword).digest();
  const hash = pbkdf2Sync(material, Buffer.from(salt, 'base64url'), 100000, 32, 'sha256').toString('base64url');
  env.DB.db.prepare('INSERT INTO users (name,password) VALUES (?,?)').run('tester', salt + '.' + hash);
  const member = await request('/api/session', { method: 'POST', origin: web,
    data: { username: 'tester', password: memberPassword } });
  assert.equal(member.status, 200);
  const memberCookie = member.headers.get('set-cookie').split(';')[0];
  assert.equal((await request('/api/users', { origin: web, cookie: memberCookie })).status, 404);

  const saved = await request('/api/application', { method: 'PUT', origin: web, cookie,
    data: { appId: 'cli_example123', secret: 'fake-secret-123' } });
  assert.equal(saved.status, 200);
  const start = await request('/api/application/authorize', { method: 'POST', origin: web, cookie });
  const upstream = new URL((await start.json()).url);
  assert.equal(upstream.searchParams.get('redirect_uri'), api + '/oauth/feishu/callback');
  assert.equal(upstream.searchParams.get('code_challenge_method'), 'S256');
  assert.match(upstream.searchParams.get('scope'), /offline_access/);
  for (const scope of userOnly) assert.ok(upstream.searchParams.get('scope').split(' ').includes(scope));
  assert.ok(!upstream.searchParams.get('scope').split(' ').includes('wiki:node:create'));
  const upstreamCallback = '/oauth/feishu/callback?state=' + upstream.searchParams.get('state') + '&code=upstream-code';
  assert.match((await request(upstreamCallback, { cookie: memberCookie })).headers.get('location'), /feishu=state/);
  assert.match((await request(upstreamCallback, { cookie })).headers.get('location'), /feishu=connected/);
  assert.match((await request(upstreamCallback, { cookie })).headers.get('location'), /feishu=state/);

  const connected = await (await request('/api/session', { origin: web, cookie })).json();
  assert.equal(connected.application.profile.name, '飞书测试');
  for (const scope of userOnly) {
    assert.ok(connected.application.userScopes.includes(scope));
    assert.ok(!connected.application.tenantScopes.includes(scope));
  }
  assert.equal(connected.clients.cursor.mcpServers.feishu.url, api + '/mcp');
  assert.equal(connected.clients.chatgpt.authentication, 'OAuth');
  assert.equal((await (await request('/api/session', { origin: web, cookie: memberCookie })).json()).application, null);

  const registered = await request('/oauth/register', { method: 'POST', data: { redirect_uris: [callback],
    token_endpoint_auth_method: 'none', client_name: 'ChatGPT' } });
  const client = (await registered.json()).client_id;
  const verifier = random();
  const details = { client_id: client, redirect_uri: callback, response_type: 'code', state: 'client-state',
    code_challenge: await digest(verifier), code_challenge_method: 'S256', resource: api + '/mcp' };
  const authPath = '/oauth/authorize?' + new URLSearchParams(details).toString();
  const consentPage = await request(authPath, { cookie });
  assert.match(consentPage.headers.get('content-type'), /text\/html/);
  assert.equal(consentPage.headers.get('referrer-policy'), 'strict-origin');
  assert.equal((await request('/health')).headers.get('referrer-policy'), 'no-referrer');
  assert.equal((await request(authPath, { method: 'POST', origin: web, cookie, form: { decision: 'allow' } })).status, 403);
  const approved = await request(authPath, { method: 'POST', origin: api, cookie, form: { decision: 'allow' } });
  const responseUrl = new URL(approved.headers.get('location'));
  assert.equal(responseUrl.searchParams.get('state'), 'client-state');

  const tokenForm = { client_id: client, grant_type: 'authorization_code', code: responseUrl.searchParams.get('code'),
    redirect_uri: callback, resource: api + '/mcp', code_verifier: verifier };
  assert.equal((await request('/oauth/token', { method: 'POST', form: { ...tokenForm, code_verifier: random() } })).status, 400);
  const credentials = await (await request('/oauth/token', { method: 'POST', form: tokenForm })).json();
  assert.ok(credentials.access_token);
  assert.equal((await request('/oauth/token', { method: 'POST', form: tokenForm })).status, 400);
  const call = (method, params) => request('/mcp', { method: 'POST', token: credentials.access_token,
    data: { jsonrpc: '2.0', id: 1, method, params } });
  const init = await (await call('initialize', { protocolVersion: '2025-11-25' })).json();
  assert.equal(init.result.protocolVersion, '2025-11-25');
  const available = (await (await call('tools/list')).json()).result.tools;
  assert.ok(available.some((tool) => tool.name === 'feishu_base_records_list'));
  assert.ok(!available.some((tool) => tool.name === 'feishu_base_records_create'));
  await t.test('user-only Wiki scopes are discovered, exposed and used for content', async () => {
    for (const name of ['feishu_wiki_spaces_list', 'feishu_wiki_spaces_get_node', 'feishu_wiki_nodes_list', 'feishu_docx_raw_content']) {
      assert.deepEqual(available.find(tool => tool.name === name)?.inputSchema.properties.identity.enum, ['user']);
    }
    assert.ok(!available.some(tool => tool.name === 'feishu_wiki_nodes_create'));
    const invoke = async (name, args) => {
      const result = (await (await call('tools/call', { name, arguments: args })).json()).result;
      assert.notEqual(result.isError, true);
      return JSON.parse(result.content[0].text).data;
    };
    assert.equal((await invoke('feishu_wiki_spaces_list', {})).items[0].name, '测试知识库');
    const { node } = await invoke('feishu_wiki_spaces_get_node', { query: { token: 'wiki_1' } });
    assert.equal((await invoke('feishu_docx_raw_content', { path: { document_id: node.obj_token } })).content, '知识库正文测试');
    const denied = (await (await call('tools/call', { name: 'feishu_wiki_spaces_list', arguments: { identity: 'tenant' } })).json()).result;
    assert.equal(denied.isError, true);
  });
  await t.test('a large authorized catalog includes Wiki on the first list response', async () => {
    const { default: catalog } = await import('../src/catalog.json', { with: { type: 'json' } });
    const old = env.DB.db.prepare('SELECT scopes FROM grants').get().scopes;
    const all = [...new Set(catalog.filter(tool => tool.identities.includes('user')).flatMap(tool => [...tool.scopes, ...tool.requiredScopes]))];
    env.DB.db.prepare('UPDATE grants SET scopes=?').run(JSON.stringify(all));
    try {
      const list = (await (await call('tools/list')).json()).result;
      assert.ok(list.tools.length > 40);
      assert.ok(list.tools.some(tool => tool.name === 'feishu_wiki_spaces_list'));
      assert.equal(list.nextCursor, undefined);
    } finally { env.DB.db.prepare('UPDATE grants SET scopes=?').run(old); }
  });
  const args = { path: { app_token: 'app_1', table_id: 'tbl_1' } };
  assert.equal((await (await call('tools/call', { name: 'feishu_base_records_create', arguments: args })).json()).result.isError, true);
  assert.equal(riskyCalls, 0);
  env.DB.db.prepare('UPDATE grants SET expires=0').run();
  const results = await Promise.all([1, 2].map(async () =>
    (await (await call('tools/call', { name: 'feishu_base_records_list', arguments: args })).json()).result));
  for (const result of results) assert.equal(JSON.parse(result.content[0].text).code, 0);
  assert.equal(refreshes, 1);

  const traversal = await (await call('tools/call', { name: 'feishu_openapi_call',
    arguments: { method: 'POST', identity: 'user', path: '/open-apis/bitable/%2e%2e/auth/v3/exchange' } })).json();
  assert.equal(traversal.result.isError, true);

  const refresh = { client_id: client, grant_type: 'refresh_token', refresh_token: credentials.refresh_token };
  assert.equal((await request('/oauth/token', { method: 'POST', form: refresh })).status, 200);
  assert.equal((await request('/oauth/token', { method: 'POST', form: refresh })).status, 400);
  await t.test('scoped keys isolate tools, identities, OAuth audiences and revocation', async () => {
    grantScopes = [...grantScopes, 'base:record:create'];
    env.DB.db.prepare('UPDATE apps SET checked=0').run();
    const keyPath = '/api/mcp-keys';
    const readTool = 'feishu_base_records_list';
    const writeTool = 'feishu_base_records_create';
    const readRules = { mode: 'read', identities: ['user'], tools: [] };
    const writeRules = { mode: 'custom', identities: ['tenant'], tools: [writeTool] };
    const apiFrom = (path, method, data, sessionCookie = cookie) =>
      request(path, { method, cookie: sessionCookie, origin: web, data });

    assert.equal((await apiFrom(keyPath, 'POST', { name: 'Invalid', rules: {
      mode: 'custom', identities: ['user'], tools: ['feishu_openapi_call'],
    } })).status, 400);
    const reader = await apiFrom(keyPath, 'POST', { name: '资料查询', rules: readRules });
    assert.equal(reader.status, 201);
    const { key: readKey } = await reader.json();
    const writer = await apiFrom(keyPath, 'POST', { name: '更新表格', rules: writeRules });
    assert.equal(writer.status, 201);
    const { key: writeKey } = await writer.json();
    assert.notEqual(readKey.id, writeKey.id);
    assert.notEqual(readKey.secret, writeKey.secret);
    const listed = await (await apiFrom(keyPath, 'GET')).json();
    assert.equal(listed.keys.length, 2);
    assert.ok(listed.tools.some((tool) => tool.name === writeTool && tool.identities.includes('tenant')));
    assert.ok(listed.keys.every((key) => !key.secret && JSON.stringify(key).includes('Bearer') === false));
    assert.ok(JSON.stringify(readKey.clients.cursor).includes(readKey.secret));
    assert.ok(!JSON.stringify(readKey.clients.chatgpt).includes(readKey.secret));
    const access = env.DB.db.prepare('SELECT secret_hash FROM mcp_keys WHERE id=?').get(readKey.id);
    assert.equal(access.secret_hash, await digest(readKey.secret));
    assert.deepEqual((await (await apiFrom(keyPath, 'GET', undefined, memberCookie)).json()).keys, []);
    assert.equal((await apiFrom(keyPath + '/' + readKey.id, 'PATCH',
      { name: 'Foreign', rules: readRules }, memberCookie)).status, 404);

    const readPath = '/mcp/' + readKey.id;
    const writePath = '/mcp/' + writeKey.id;
    const rpc = (path, token, method, params) => request(path, { method: 'POST', token,
      data: { jsonrpc: '2.0', id: 4, method, params } });
    assert.equal((await rpc('/mcp', readKey.secret, 'initialize')).status, 401);
    assert.equal((await rpc(writePath, readKey.secret, 'initialize')).status, 401);
    assert.equal((await rpc(readPath, credentials.access_token, 'initialize')).status, 401);
    const readList = (await (await rpc(readPath, readKey.secret, 'tools/list')).json()).result.tools;
    assert.ok(readList.some((tool) => tool.name === readTool));
    assert.ok(readList.every((tool) => tool.annotations.readOnlyHint));
    assert.ok(readList.every((tool) => tool.inputSchema.properties.identity.enum.join() === 'user'));
    const writeList = (await (await rpc(writePath, writeKey.secret, 'tools/list')).json()).result.tools;
    assert.deepEqual(writeList.map((tool) => tool.name), [writeTool]);
    assert.deepEqual(writeList[0].inputSchema.properties.identity.enum, ['tenant']);
    const fullArgs = { ...args, data: { fields: { 名称: '测试记录' } } };
    for (const [path, key, name, parameters] of [
      [readPath, readKey, writeTool, fullArgs],
      [readPath, readKey, 'feishu_openapi_call', { identity: 'tenant', method: 'POST', path: '/open-apis/bitable/v1/apps/app_1/tables/tbl_1/records' }],
      [writePath, writeKey, writeTool, { ...fullArgs, identity: 'user' }],
    ]) {
      const denied = await rpc(path, key.secret, 'tools/call', { name, arguments: parameters });
      assert.equal((await denied.json()).result.isError, true);
    }
    assert.equal(riskyCalls, 0);
    const good = await rpc(writePath, writeKey.secret, 'tools/call', { name: writeTool, arguments: fullArgs });
    assert.equal(JSON.parse((await good.json()).result.content[0].text).code, 0);
    assert.equal(riskyCalls, 1);

    const challenge = (await request(readPath)).headers.get('www-authenticate');
    const discoveryPath = '/.well-known/oauth-protected-resource' + readPath;
    assert.ok(challenge.includes(api + discoveryPath));
    const resource = await (await request(discoveryPath)).json();
    assert.equal(resource.resource, api + readPath);
    const issuer = resource.authorization_servers[0];
    const issuerPath = new URL(issuer).pathname;
    const meta = await (await request('/.well-known/oauth-authorization-server' + issuerPath)).json();
    assert.equal(meta.issuer, issuer);
    assert.equal(meta.authorization_endpoint, issuer + '/authorize');
    const proof = random();
    const auth = issuerPath + '/authorize?' + new URLSearchParams({
      ...details, resource: api + readPath, code_challenge: await digest(proof),
    });
    assert.equal((await request(auth, { cookie: memberCookie })).status, 403);
    const loginRedirect = (await request(auth)).headers.get('location');
    assert.equal(new URL(loginRedirect).searchParams.get('authorize'), auth);
    const scopedConsentPage = await request(auth, { cookie });
    assert.equal(scopedConsentPage.headers.get('referrer-policy'), 'strict-origin');
    assert.match(await scopedConsentPage.text(), /资料查询/);
    assert.equal((await request(auth, { method: 'POST', origin: 'null', cookie, form: { decision: 'allow' } })).status, 403);
    const consent = await request(auth, { method: 'POST', origin: api, cookie, form: { decision: 'allow' } });
    const tokenEndpoint = new URL(meta.token_endpoint).pathname;
    const otherTokenEndpoint = writePath.replace('/mcp/', '/oauth/mcp/') + '/token';
    const scopedForm = { ...tokenForm, code: new URL(consent.headers.get('location')).searchParams.get('code'),
      resource: api + readPath, code_verifier: proof };
    const { resource: _resource, ...omittedResource } = scopedForm;
    assert.equal((await request(otherTokenEndpoint, { method: 'POST', form: omittedResource })).status, 400);
    assert.equal((await request('/oauth/token', { method: 'POST', form: omittedResource })).status, 400);
    const issued = await request(tokenEndpoint, { method: 'POST', form: scopedForm });
    assert.equal(issued.status, 200);
    const oauth = await issued.json();
    assert.equal((await rpc(writePath, oauth.access_token, 'initialize')).status, 401);
    assert.equal((await rpc(readPath, oauth.access_token, 'tools/list')).status, 200);

    const edited = await apiFrom(keyPath + '/' + readKey.id, 'PATCH', { name: '仅查表格', rules: {
      mode: 'custom', identities: ['user'], tools: [readTool],
    } });
    assert.equal(edited.status, 200);
    const editedList = (await (await rpc(readPath, oauth.access_token, 'tools/list')).json()).result.tools;
    assert.deepEqual(editedList.map((tool) => tool.name), [readTool]);
    const updatedApp = await apiFrom('/api/application', 'PUT', { appId: 'cli_example123', secret: 'new-fake-secret-123' });
    assert.equal(updatedApp.status, 200);
    assert.equal((await rpc(readPath, readKey.secret, 'initialize')).status, 200);

    const rotation = await apiFrom(keyPath + '/' + readKey.id + '/rotate', 'POST');
    assert.equal(rotation.status, 200);
    const { key: rotated } = await rotation.json();
    assert.equal(rotated.id, readKey.id);
    assert.notEqual(rotated.secret, readKey.secret);
    assert.equal((await rpc(readPath, readKey.secret, 'initialize')).status, 401);
    assert.equal((await rpc(readPath, oauth.access_token, 'initialize')).status, 401);
    assert.equal((await request(tokenEndpoint, { method: 'POST',
      form: { client_id: client, grant_type: 'refresh_token', refresh_token: oauth.refresh_token } })).status, 400);
    assert.equal((await rpc(readPath, rotated.secret, 'initialize')).status, 200);
    assert.equal((await rpc(writePath, writeKey.secret, 'initialize')).status, 200);
    assert.equal((await apiFrom(keyPath + '/' + readKey.id, 'DELETE')).status, 200);
    assert.equal((await rpc(readPath, rotated.secret, 'initialize')).status, 404);
    assert.equal((await rpc(writePath, writeKey.secret, 'initialize')).status, 200);
    assert.equal((await rpc('/mcp', credentials.access_token, 'initialize')).status, 200);
    const replaced = await apiFrom('/api/application', 'PUT', { appId: 'cli_replacement123', secret: 'replacement-fake-secret' });
    assert.equal(replaced.status, 200);
    assert.equal((await rpc(writePath, writeKey.secret, 'initialize')).status, 404);
  });

  env.ADMIN_PASSWORD = random();
  assert.equal((await request('/mcp', { token: credentials.access_token })).status, 401);
  assert.equal((await request('/api/session', { origin: web, cookie })).status, 401);
  env.DB.db.close();
});

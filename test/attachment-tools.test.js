import assert from 'node:assert/strict';
import test from 'node:test';
import { now, random, seal } from '../src/core.js';
import { allowedTools } from '../src/mcp-keys.js';
import { invokeTool } from '../src/tools.js';

const driveTool = 'feishu_upload_attachment';
const wikiTool = 'feishu_upload_attachment_to_wiki';
const moveTool = 'feishu_move_file_to_wiki';
const statusTool = 'feishu_wiki_file_move_status';
const ordinaryChatHost = 'oaisdmntprwestus3.blob.core.windows.net';
const fixtureFile = {
  download_url: 'https://files.oaiusercontent.com/fixture?signature=example',
  file_id: 'file_fixture',
  file_name: '课程作业.pdf',
  mime_type: 'application/pdf',
};

test('attachment descriptors preserve ChatGPT file injection and scoped Key restrictions', () => {
  const access = { user: [], tenant: ['drive:file:upload', 'wiki:node:move', 'wiki:space:read'] };
  const read = allowedTools(access, { mode: 'read', identities: ['tenant'] }).tools.map(tool => tool.name);
  assert.ok(read.includes(statusTool));
  assert.ok(!read.includes(wikiTool));
  assert.ok(!read.includes(moveTool));
  const custom = allowedTools(access, { mode: 'custom', identities: ['tenant'], tools: [wikiTool] }).tools;
  assert.deepEqual(custom.map(tool => tool.name), [wikiTool]);
  const tool = custom[0];
  assert.deepEqual(tool._meta['openai/fileParams'], ['file']);
  assert.deepEqual(Object.keys(tool.inputSchema.properties.file.properties).sort(),
    ['download_url', 'file_id', 'file_name', 'mime_type']);
  assert.deepEqual(tool.inputSchema.properties.file.required, ['download_url','file_id']);
  assert.ok(tool.inputSchema.required.includes('file'));
  assert.deepEqual(tool.inputSchema.properties.identity.enum, ['tenant']);
  assert.equal(tool.annotations.readOnlyHint, false);
  assert.equal(tool.annotations.destructiveHint, false);

  const noUpload = allowedTools({ user: [], tenant: ['wiki:wiki'] }, null).tools;
  assert.ok(!noUpload.some(tool => tool.name === wikiTool || tool.name === driveTool));
});

test('original file bytes reach Drive and Wiki and large attachments are split', async (t) => {
  const logs = t.mock.method(console, 'info', () => {});
  const env = { DATA_KEY: random() };
  const app = { app_key: 'attachment-fixture', tenant_expiry: now() + 7200 };
  app.tenant_token = await seal(env, 'test-tenant', app.app_key + ':tenant');
  const access = { user: [], tenant: ['drive:file:upload','wiki:node:move','wiki:space:read'] };
  const original = Uint8Array.of(37, 80, 68, 70, 0, 127, 255);
  const blockSize = 4 * 1024 * 1024;
  const fullSize = blockSize * 5 + 3;
  let uploads = 0;
  let sources = 0;
  const parts = [];
  let throttle = true;
  t.mock.method(globalThis, 'fetch', async (input, init) => {
    const url = new URL(input);
    if (url.hostname === 'files.oaiusercontent.com' || url.hostname === ordinaryChatHost) {
      sources++;
      assert.equal(init.headers.Authorization, undefined);
      assert.equal(init.redirect, 'manual');
      if (url.pathname === '/bad-redirect') return new Response(null, { status: 302,
        headers: { Location: 'http://169.254.169.254/inaccessible' } });
      if (url.pathname === '/large') {
        let emitted = 0;
        const stream = new ReadableStream({
          pull(controller) {
            if (emitted === fullSize) { controller.close(); return; }
            const length = Math.min(1038091, fullSize - emitted);
            controller.enqueue(new Uint8Array(length).fill(174));
            emitted += length;
          },
        });
        return new Response(stream, { headers: { 'Content-Length': String(fullSize) } });
      }
      assert.equal(url.searchParams.get('signature'), 'example');
      return new Response(original, { headers: { 'Content-Disposition': "attachment; filename*=UTF-8''%E6%A0%B7%E4%BE%8B.pdf" } });
    }
    assert.equal(url.origin,'https://open.feishu.cn');
    assert.equal(init.headers.Authorization, 'Bearer test-tenant');
    switch (url.pathname) {
      case '/open-apis/drive/v1/files/upload_all': {
        const form = init.body;
        assert.ok(form instanceof FormData);
        assert.deepEqual(new Uint8Array(await form.get('file').arrayBuffer()), original);
        assert.equal(form.get('size'), String(original.length));
        assert.equal(form.get('file').name, form.get('file_name'));
        const destination = uploads++ === 0 ? ['explorer','folder_fixture'] : ['wiki','wik_fixture'];
        assert.deepEqual([form.get('parent_type'),form.get('parent_node')], destination);
        return Response.json({ code: 0, data: { file_token: 'uploaded_file' } });
      }
      case '/open-apis/drive/v1/files/upload_prepare':
        assert.deepEqual(JSON.parse(init.body), { file_name: fixtureFile.file_name, parent_type: 'wiki', parent_node: 'wik_fixture', size: fullSize });
        return Response.json({ code: 0, data: { upload_id: 'some-upload', block_size: blockSize, block_num: 6 } });
      case '/open-apis/drive/v1/files/upload_part': {
        const form = init.body;
        const data = new Uint8Array(await form.get('file').arrayBuffer());
        assert.equal(form.get('upload_id'), 'some-upload');
        assert.equal(form.get('seq'), String(parts.length));
        if (throttle) {
          throttle = false;
          return Response.json({ code: 1061045, msg: 'rate limited' });
        }
        assert.equal(Number(form.get('size')), data.length);
        assert.equal(data[0], 174);
        assert.equal(data.at(-1), 174);
        parts.push(data.length);
        return Response.json({ code: 0 });
      }
      case '/open-apis/drive/v1/files/upload_finish':
        assert.deepEqual(JSON.parse(init.body), { upload_id: 'some-upload', block_num: 6 });
        assert.deepEqual(parts, [blockSize,blockSize,blockSize,blockSize,blockSize,3]);
        return Response.json({ code: 0, data: { file_token: 'chunked_file' } });
      case '/open-apis/wiki/v2/spaces/123456/nodes/move_docs_to_wiki':
        assert.deepEqual(JSON.parse(init.body), {
          obj_type: 'file', obj_token: 'uploaded_file', parent_wiki_token: 'wik_fixture', apply: false,
        });
        return Response.json({ code: 0, data: { task_id: 'task-fixture' } });
      case '/open-apis/wiki/v2/tasks/task-fixture':
        assert.equal(url.searchParams.get('task_type'), 'move');
        return Response.json({ code: 0, data: { task: { move_result: [
          { status: 0, node: { node_token: 'wik_child' } },
        ] } } });
      default:
        throw new Error('Unexpected fixture URL: ' + url.pathname);
    }
  });

  const invoke = (name, args, context = access) => invokeTool(env, app, context, name, args);
  await assert.rejects(invoke(wikiTool, { file: fixtureFile, wiki_node: 'wik_fixture', identity: 'user' }), /未获得飞书权限/);
  await assert.rejects(invoke(driveTool, { file: '/mnt/data/private-report.pdf' }), /ChatGPT 原始文件/);
  await assert.rejects(invoke(wikiTool, {
    file: { ...fixtureFile, download_url: 'https://files.oaiusercontent.com.example.com/private-path?signature=secret' },
    wiki_node: 'wik_fixture',
  }), /附件引用/);
  assert.equal(sources, 0);
  await assert.rejects(invoke(driveTool, {
    file: { ...fixtureFile, download_url: 'https://anotheraccount.blob.core.windows.net/fixture?signature=example' },
  }), /附件引用/);
  assert.equal(sources, 0);
  await assert.rejects(invoke(wikiTool, {
    file: { ...fixtureFile, download_url: 'https://files.oaiusercontent.com/bad-redirect' }, wiki_node: 'wik_fixture',
  }), /无法读取的地址/);
  assert.equal(uploads, 0);

  const toDrive = (await invoke(driveTool, { file: fixtureFile, folder_token: 'folder_fixture' })).structuredContent;
  assert.equal(toDrive.file_name, fixtureFile.file_name);
  assert.equal(toDrive.file_token, 'uploaded_file');
  const { file_name: _omitted, mime_type: _mimeOmitted, ...reference } = fixtureFile;
  const fromOrdinaryChat = { ...reference, download_url: `https://${ordinaryChatHost}/fixture?signature=example` };
  const toWiki = (await invoke(wikiTool, { file: fromOrdinaryChat, wiki_node: 'https://team.feishu.cn/wiki/wik_fixture?from=share' })).structuredContent;
  assert.equal(toWiki.file_name, '样例.pdf');
  assert.deepEqual(toWiki.destination, { type: 'wiki', node: 'wik_fixture' });
  const large = await invoke(wikiTool, { file: { ...fixtureFile, download_url: 'https://files.oaiusercontent.com/large' }, wiki_node: 'wik_fixture' });
  assert.equal(large.structuredContent.file_token, 'chunked_file');
  const move = (await invoke(moveTool, { file_token: toDrive.file_token, wiki_space_id: '123456', wiki_node: 'wik_fixture' })).structuredContent;
  assert.equal(move.status, 'pending');
  const status = (await invoke(statusTool, { task_id: move.task_id, identity: move.identity })).structuredContent;
  assert.equal(status.status, 'mounted');
  assert.equal(status.wiki_node_token, 'wik_child');
  const events = logs.mock.calls.map(({ arguments: [event] }) => event);
  assert.equal(events[0].fileType, 'string');
  assert.deepEqual(events[1], {
    event: 'feishu_attachment_download', outcome: 'blocked_download_host', destination: 'wiki',
    fileType: 'object', fileIdType: 'string', downloadUrlType: 'string', hasMimeType: true,
    hasFileName: true, hostname: 'files.oaiusercontent.com.example.com', redirect: false,
  });
  assert.equal(events[2].outcome, 'blocked_download_host');
  assert.equal(events[3].redirect, true);
  assert.equal(events[4].outcome, 'downloaded');
  assert.equal(events[5].hostname, ordinaryChatHost);
  assert.equal(events[5].outcome, 'downloaded');
  assert.doesNotMatch(JSON.stringify(events), /private-|secret|file_fixture|课程作业|wik_fixture/);
});

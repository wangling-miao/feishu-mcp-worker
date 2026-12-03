import { HttpError, obj, textBody } from './core.js';
import { FEISHU } from './feishu.js';

const SINGLE_UPLOAD = 20 * 1024 * 1024;
const MAX_ATTACHMENT = 512 * 1024 * 1024;
const MAX_BLOCK = 4 * 1024 * 1024;
const PART_INTERVAL_MS = 210; // Feishu allows at most five part requests per second.
const DRIVE = '/open-apis/drive/v1/files';
const WIKI = '/open-apis/wiki/v2';
const UPLOAD_SCOPES = ['drive:file:upload', 'drive:file', 'drive:drive'];
const MOVE_SCOPES = ['wiki:node:move', 'wiki:wiki'];
const STATUS_SCOPES = ['wiki:space:read', 'wiki:wiki', 'wiki:wiki:readonly'];
const CHATGPT_BLOB_HOST = 'oaisdmntprwestus3.blob.core.windows.net';
const identities = ['user', 'tenant'];
const wikiNode = {
  type: 'string', description: '目标飞书知识库节点链接，或知识库的 node_token。',
};
const file = {
  type: 'object',
  description: '用户在当前 ChatGPT 对话中提供的原始附件。',
  properties: {
    download_url: { type: 'string', description: 'ChatGPT 为此附件提供的临时下载地址。' },
    file_id: { type: 'string' },
    mime_type: { type: 'string' },
    file_name: { type: 'string' },
  },
  required: ['download_url', 'file_id'],
  additionalProperties: false,
};

function definition(name, title, description, scopes, properties, required, handler, options = {}) {
  return {
    name, title, description, scopes, identities, requiredScopes: [],
    inputSchema: {
      type: 'object', properties: { ...properties, identity: {
        type: 'string', enum: identities, description: '调用身份。省略时优先使用已授权的用户身份。',
      } },
      required, additionalProperties: false,
    },
    read: options.read === true, destructive: options.destructive === true, handler,
    ...(properties.file ? { meta: { 'openai/fileParams': ['file'] } } : {}),
  };
}

export const attachmentTools = [
  definition('feishu_upload_attachment', '上传附件到飞书云盘',
    '将 ChatGPT 中用户提供的原始附件上传至飞书云盘。可指定目标文件夹，省略时上传到调用身份的根目录。',
    UPLOAD_SCOPES, {
      file,
      folder_token: { type: 'string', description: '可选。飞书云盘文件夹 token。' },
    }, ['file'], (args, token) => upload(args, token, {
      type: 'explorer', node: args.folder_token === undefined ? '' : resourceId(args.folder_token, '文件夹 token'),
    })),
  definition('feishu_upload_attachment_to_wiki', '上传附件至知识库节点',
    '保留 ChatGPT 原始附件的文件格式，将文件直接上传到指定飞书知识库节点下。',
    UPLOAD_SCOPES, { file, wiki_node: wikiNode }, ['file', 'wiki_node'],
    (args, token) => upload(args, token, { type: 'wiki', node: wikiToken(args.wiki_node) })),
  definition('feishu_move_file_to_wiki', '挂载已有飞书文件至知识库',
    '将已经上传到飞书云盘的文件移动到指定知识库节点。若返回 task_id，使用 feishu_wiki_file_move_status 查询。',
    MOVE_SCOPES, {
      file_token: { type: 'string', description: '已有飞书云盘文件的 file_token。' },
      wiki_space_id: { type: 'string', description: '目标节点所在的知识空间 ID。可通过知识库节点信息获取。' },
      wiki_node: wikiNode,
    }, ['file_token', 'wiki_space_id', 'wiki_node'], moveFile, { destructive: true }),
  definition('feishu_wiki_file_move_status', '查询知识库挂载结果',
    '查询飞书知识库文件移动任务，使用发起任务时的同一调用身份。',
    STATUS_SCOPES, {
      task_id: { type: 'string', description: '挂载已有文件至知识库返回的任务 ID。' },
    }, ['task_id'], moveStatus, { read: true }),
];

function resourceId(value, label) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{1,256}$/.test(value)) {
    throw new HttpError(400, label + '无效');
  }
  return value;
}

function wikiToken(value) {
  if (typeof value === 'string' && value.startsWith('https://')) {
    let url;
    try { url = new URL(value); }
    catch { throw new HttpError(400, '知识库链接无效'); }
    if (!/^(?:[a-z0-9-]+\.)+(?:feishu\.cn|larksuite\.com|larkoffice\.com)$/.test(url.hostname)
      || url.username || url.password || url.port) throw new HttpError(400, '知识库链接无效');
    value = /^\/wiki\/([A-Za-z0-9_-]+)\/?$/.exec(url.pathname)?.[1];
  }
  return resourceId(value, '知识库节点 token');
}

function downloadUrl(value, report, base) {
  if (typeof value !== 'string') {
    report('missing_download_url');
    throw new HttpError(400, '缺少 ChatGPT 附件的临时下载地址');
  }
  let url;
  try { url = new URL(value, base); }
  catch {
    report('invalid_download_url', { redirect: Boolean(base) });
    throw new HttpError(400, 'ChatGPT 附件的下载地址无效');
  }
  const unsafe = url.protocol !== 'https:' || url.username || url.password || url.port;
  const trustedHost = url.hostname === CHATGPT_BLOB_HOST || /^(?:[a-z0-9-]+\.)+oaiusercontent\.com$/.test(url.hostname);
  if (unsafe || !trustedHost) {
    report(unsafe ? 'unsafe_download_url' : 'blocked_download_host', {
      hostname: url.hostname.slice(0, 253), redirect: Boolean(base),
    });
    throw new HttpError(400, '请提供 ChatGPT 传入的附件引用');
  }
  return url;
}

async function download(reference, destinationType) {
  const report = (outcome, details) => console.info({
    event: 'feishu_attachment_download', outcome, destination: destinationType,
    fileType: reference === null ? 'null' : Array.isArray(reference) ? 'array' : typeof reference,
    fileIdType: typeof reference?.file_id,
    downloadUrlType: typeof reference?.download_url,
    hasMimeType: typeof reference?.mime_type === 'string',
    hasFileName: typeof reference?.file_name === 'string',
    ...details,
  });
  if (!obj(reference) || typeof reference.file_id !== 'string' || !reference.file_id.trim()) {
    report('invalid_file_reference');
    throw new HttpError(400, '请附上 ChatGPT 原始文件');
  }
  let url = downloadUrl(reference.download_url, report);
  const signal = AbortSignal.timeout(120000);
  for (let redirects = 0; redirects <= 4; redirects++) {
    let response;
    try {
      response = await fetch(url.href, {
        method: 'GET', redirect: 'manual', signal, headers: { 'Accept-Encoding': 'identity' },
      });
    } catch {
      report('download_network_error', { hostname: url.hostname });
      throw new HttpError(502, '无法读取 ChatGPT 附件，请重新附加后重试');
    }
    if (response.status === 200 && response.body) {
      report('downloaded', { hostname: url.hostname });
      return response;
    }
    await response.body?.cancel().catch(() => {});
    const location = response.headers.get('Location');
    if (response.status >= 300 && response.status <= 399 && location) {
      try { url = downloadUrl(location, report, url); }
      catch { throw new HttpError(502, 'ChatGPT 附件转到了无法读取的地址'); }
    } else {
      report('download_http_error', { hostname: url.hostname, status: response.status });
      throw new HttpError(502, '无法读取 ChatGPT 附件，请重新附加后重试');
    }
  }
  report('download_redirect_limit', { hostname: url.hostname });
  throw new HttpError(502, 'ChatGPT 附件暂时无法读取');
}

function fileName(reference, headers) {
  const disposition = headers.get('Content-Disposition') || '';
  const utf8 = /filename\*\s*=\s*UTF-8'[^']*'([^;]+)/i.exec(disposition)?.[1];
  let headerName;
  if (utf8) {
    try { headerName = decodeURIComponent(utf8.trim()); } catch {}
  }
  if (!headerName) {
    const ascii = /(?:^|;)\s*filename\s*=\s*(?:"([^"]+)"|([^;]+))/i.exec(disposition);
    headerName = ascii?.[1] || ascii?.[2];
  }
  const candidate = (typeof reference.file_name === 'string' && reference.file_name.trim()) || headerName || reference.file_id;
  const basename = candidate?.split(/[/\\]/).at(-1)?.replace(/[\u0000-\u001f\u007f]/g, '').trim();
  if (!basename || basename === '.' || basename === '..') {
    throw new HttpError(400, '附件缺少原始文件名，请重新附加文件');
  }
  if (Array.from(basename).length > 250) throw new HttpError(400, '飞书文件名最多支持 250 个字符');
  return basename;
}

async function feishuData(path, token, body) {
  const headers = { Authorization: 'Bearer ' + token, Accept: 'application/json' };
  const multipart = body instanceof FormData;
  if (body !== undefined && !multipart) headers['Content-Type'] = 'application/json';
  const response = await fetch(FEISHU + path, {
    method: body === undefined ? 'GET' : 'POST', headers, redirect: 'manual',
    body: multipart || body === undefined ? body : JSON.stringify(body), signal: AbortSignal.timeout(25000),
  }).catch(() => { throw new HttpError(502, '飞书请求超时或连接失败'); });
  let result;
  try { result = JSON.parse(await textBody(response, 65536)); }
  catch {
    if (response.status !== 429) throw new HttpError(502, '飞书返回了无法解析的响应');
  }
  if (response.status === 429 || result?.code === 1061045) {
    throw new HttpError(429, '飞书请求过于频繁，请稍后重试');
  }
  if (!response.ok || result?.code !== 0) {
    const code = Number.isInteger(result?.code) && result.code !== 0 ? result.code : response.status;
    const message = typeof result?.msg === 'string' ? result.msg.slice(0, 160) : '';
    throw new HttpError(502, '飞书拒绝操作（' + code + '）' + (message ? ' ' + message : ''));
  }
  return result.data || {};
}

function multipart(fields, blob, name) {
  const form = new FormData();
  for (const [key, value] of Object.entries(fields)) form.append(key, String(value));
  form.append('file', blob, name);
  return form;
}

async function* attachmentParts(stream, size, blockSize) {
  const reader = stream.getReader();
  let block = new Uint8Array(blockSize);
  let used = 0;
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > size) throw new HttpError(502, '下载的附件大小与声明不一致');
      let offset = 0;
      while (offset < value.byteLength) {
        const count = Math.min(blockSize - used, value.byteLength - offset);
        block.set(value.subarray(offset, offset + count), used);
        used += count;
        offset += count;
        if (used === blockSize) {
          yield block;
          block = new Uint8Array(blockSize);
          used = 0;
        }
      }
    }
    if (total !== size) throw new HttpError(502, '下载的附件大小与声明不一致');
    if (used) yield block.subarray(0, used);
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

async function collectSmall(stream, size, mime) {
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (size !== null && total > size) throw new HttpError(502, '下载的附件大小与声明不一致');
      if (total > SINGLE_UPLOAD) throw new HttpError(413, '大于 20 MB 的附件需要下载服务提供文件大小');
      chunks.push(value);
    }
    if (size !== null && total !== size) throw new HttpError(502, '下载的附件大小与声明不一致');
    if (!total) throw new HttpError(400, '飞书不能上传空文件');
    return new Blob(chunks, { type: mime });
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

async function uploadParts(stream, size, fields, name, token) {
  const plan = await feishuData(DRIVE + '/upload_prepare', token, { ...fields, size });
  if (typeof plan.upload_id !== 'string' || !plan.upload_id || !Number.isInteger(plan.block_size)
    || plan.block_size <= 0 || plan.block_size > MAX_BLOCK || plan.block_num !== Math.ceil(size / plan.block_size)) {
    throw new HttpError(502, '飞书返回的分片策略无效');
  }
  let seq = 0;
  let nextPartAt = 0;
  for await (const bytes of attachmentParts(stream, size, plan.block_size)) {
    const remaining = nextPartAt - Date.now();
    if (remaining > 0) await new Promise(resolve => setTimeout(resolve, remaining));
    const body = multipart({ upload_id: plan.upload_id, seq, size: bytes.byteLength }, new Blob([bytes]), name);
    nextPartAt = Date.now() + PART_INTERVAL_MS;
    try {
      await feishuData(DRIVE + '/upload_part', token, body);
    } catch (error) {
      if (!(error instanceof HttpError) || error.status !== 429) throw error;
      await new Promise(resolve => setTimeout(resolve, 1000));
      nextPartAt = Date.now() + PART_INTERVAL_MS;
      await feishuData(DRIVE + '/upload_part', token, body);
    }
    seq++;
  }
  return feishuData(DRIVE + '/upload_finish', token, { upload_id: plan.upload_id, block_num: seq });
}

async function upload(args, token, destination) {
  const response = await download(args.file, destination.type);
  const stream = response.body;
  try {
    const name = fileName(args.file, response.headers);
    const contentLength = response.headers.get('Content-Length');
    const encoding = response.headers.get('Content-Encoding');
    const size = contentLength !== null && /^(0|[1-9][0-9]*)$/.test(contentLength)
      && (!encoding || encoding === 'identity') ? Number(contentLength) : null;
    if (size === 0) throw new HttpError(400, '飞书不能上传空文件');
    if (size > MAX_ATTACHMENT) throw new HttpError(413, 'ChatGPT 附件超过 512 MB');
    const fields = { file_name: name, parent_type: destination.type, parent_node: destination.node };
    let result;
    if (size > SINGLE_UPLOAD) {
      result = await uploadParts(stream, size, fields, name, token);
    } else {
      const mime = typeof args.file.mime_type === 'string' ? args.file.mime_type :
        response.headers.get('Content-Type') || 'application/octet-stream';
      const body = await collectSmall(stream, size, mime);
      result = await feishuData(DRIVE + '/upload_all', token,
        multipart({ ...fields, size: body.size }, body, name));
    }
    if (typeof result.file_token !== 'string' || !result.file_token) throw new HttpError(502, '飞书未返回上传文件的 token');
    return {
      status: 'uploaded', file_token: result.file_token, file_name: name, destination,
      ...(typeof result.wiki_token === 'string' ? { wiki_node_token: result.wiki_token } : {}),
    };
  } finally {
    if (!stream.locked) await stream.cancel().catch(() => {});
  }
}

async function moveFile(args, token, identity) {
  const space = resourceId(args.wiki_space_id, '知识空间 ID');
  const parent = wikiToken(args.wiki_node);
  const fileToken = resourceId(args.file_token, '文件 token');
  const data = await feishuData(WIKI + '/spaces/' + space + '/nodes/move_docs_to_wiki', token, {
    parent_wiki_token: parent, obj_type: 'file', obj_token: fileToken, apply: false,
  });
  if (typeof data.wiki_token === 'string' && data.wiki_token) {
    return { status: 'mounted', file_token: fileToken, wiki_node_token: data.wiki_token, identity };
  }
  if (typeof data.task_id === 'string' && data.task_id) {
    return { status: 'pending', file_token: fileToken, task_id: data.task_id, identity };
  }
  throw new HttpError(502, '飞书未返回挂载结果');
}

async function moveStatus(args, token, identity) {
  const taskId = resourceId(args.task_id, '挂载任务 ID');
  const data = await feishuData(WIKI + '/tasks/' + taskId + '?task_type=move', token);
  const result = data.task?.move_result?.[0];
  const status = result?.status === 0 ? 'mounted' : !result || result.status === 1 ? 'pending' : 'failed';
  return {
    status, task_id: taskId, identity,
    ...(result?.node?.node_token ? { wiki_node_token: result.node.node_token } : {}),
    ...(status === 'failed' && typeof result.status_msg === 'string' ? { reason: result.status_msg } : {}),
  };
}

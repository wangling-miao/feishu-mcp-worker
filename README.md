# 飞书 MCP · Worker

飞书 OAuth、MCP 接口和权限管理服务。管理界面见 [feishu-mcp-pages](https://github.com/wangling-miao/feishu-mcp-pages)。

## 部署

准备 Node.js 22、一个 Cloudflare 账户和两个同主域的 HTTPS 子域名。下方以 `feishu-worker.example.com` 和 `feishu.example.com` 为例。为目标账户创建具有 Workers Scripts 和 D1 编辑权限的 API Token。

| 变量 | 值 |
| --- | --- |
| `CLOUDFLARE_ACCOUNT_ID` | Cloudflare 账户 ID |
| `CLOUDFLARE_ZONE_ID` | Worker 自定义域名对应的 Zone ID |
| `CLOUDFLARE_API_TOKEN` | Cloudflare API Token |
| `PUBLIC_ORIGIN` | Worker 地址，例如 `https://feishu-worker.example.com` |
| `WEB_ORIGIN` | Pages 地址，例如 `https://feishu.example.com` |
| `FEISHU_PROJECT_NAME` | Worker 和 D1 名称，默认 `feishu-mcp` |

设置上述变量后，在仓库根目录执行：

```sh
npm ci
npm run deploy
curl --fail https://feishu-worker.example.com/health
```

脚本会初始化 D1、部署 Worker 并绑定 Worker 自定义域名。首次部署时，从终端显示的本地文件中读取管理员 `wangling` 的随机密码。随后按 [Pages 部署说明](https://github.com/wangling-miao/feishu-mcp-pages#部署) 部署管理界面。

## 连接飞书

1. 在 [飞书开放平台](https://open.feishu.cn/app) 创建企业自建应用，开通所需权限并发布应用版本。
2. 在应用的安全设置添加重定向地址 `https://feishu-worker.example.com/oauth/feishu/callback`。需要持续使用用户授权时，开通刷新 `user_access_token` 的权限。
3. 登录 Pages 管理界面，填写 App ID 和 App Secret，选择「保存并授权」。
4. 从「MCP Keys」创建连接，选择工具范围和调用身份。

## 接入客户端

| 客户端 | 配置方式 |
| --- | --- |
| Cursor | 复制管理页生成的配置，保存到 `.cursor/mcp.json` 或 `~/.cursor/mcp.json` |
| ChatGPT | 在自定义 MCP 中填写管理页的服务器地址，选择 OAuth 并授权 |
| 其他 HTTP MCP 客户端 | 使用该 Key 的 `/mcp/<id>` 地址和 `Authorization: Bearer <Key>` |

可以为不同客户端创建独立的 Key，分别选择只读、指定工具或全部工具。轮换或撤销 Key 后，在对应客户端更新连接。

上传 ChatGPT 附件时，把文件附到当前消息，再指定云盘文件夹或飞书知识库节点。`feishu_upload_attachment` 上传到云盘，`feishu_upload_attachment_to_wiki` 上传到指定知识库节点。

## 更新和维护

- 更新部署时，使用原来的 `FEISHU_PROJECT_NAME` 再运行 `npm run deploy`。
- 在 Worker 的 **Settings → Variables and Secrets** 修改 `ADMIN_PASSWORD`，再使用新密码登录。升级时保留 `DATA_KEY`，以便读取已有飞书凭证。
- 运行 `npm test` 执行集成测试，或运行 `npm run build` 生成 `dist/worker.js`。

## 许可

本项目使用 [MIT](LICENSE)。飞书工具元数据源自 [Lark CLI](https://github.com/larksuite/cli/tree/c5fbf1a52df77d5cb9cac2b1501770b2fb9af7d2/internal/registry/catalog)，保留其 [MIT 许可声明](LICENSE-LARK-CLI)。

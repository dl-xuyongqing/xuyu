# 须臾 · 只此一次

> 聊完就散，看完就删。有些话，到这里就好。

一个运行在 GitHub Pages 上的静态页面，提供两种互补能力：

1. **短链接模式**：纯 P2P 手动交换，不经过 Worker。发起方生成邀请短链接，接收方打开后生成应答短链接，发起方粘贴应答后直连聊天。
2. **一次性密钥分享（`/secret.html`）**：把 API Key、密码或任意敏感文本加密成只能打开一次的链接。明文在本机用 AES-256-GCM 加密，解密密钥只藏在链接的 `#` 片段里，不会发给服务器；接收方点击查看后，服务器上的密文立即删除，未读取的到期自动清理。

聊天内容只走浏览器之间的 WebRTC 点对点加密连接，不使用 TURN，不绑定银行卡，也不产生中继流量费用。消息只存在于当前页面内存中，关闭、刷新或销毁后立即消失。

项目名 `xuyu`（须臾），Worker 名为 `xuyu-api`。一次性密钥分享与聊天相互独立：聊天短链接不依赖服务器，Worker 只为一次性密钥分享暂存密文。为兼容改名前的分享链接，客户端加密协议命名空间仍沿用历史值 `p2p-ephemeral-chat`。

## 功能

- 使用短链接建立连接，不经过 Worker，不提供短码或房间号 + 密钥配对
- 短链接完全在本机生成压缩邀请 / 应答链接
- 不生成二维码
- 每个临时连接严格 1 对 1，第三人无法加入
- ECDH P-256 临时密钥协商 + HKDF + AES-256-GCM 应用层加密
- WebRTC DataChannel 自带 DTLS 加密
- 仅使用免费公共 STUN，不配置任何 TURN 中继
- 连接后生成 8 位安全码，双方可口头核对
- 聊天不使用 `localStorage`、`sessionStorage`、IndexedDB、Cookie 或 Service Worker
- 每个连接有倒计时，过期、销毁、关闭或刷新后立即失效
- 一次性密钥分享：明文在浏览器内用 AES-256-GCM 加密，明文和解密密钥都不上传
- 一次性密钥分享：读取即事务删除，并发读取只有一个人能拿到密文；未读到期自动清理，发送方可主动作废
- 一次性密钥分享：链接可设 5 分钟、1 小时、24 小时或 3 天；支持桌面和手机
- 无构建步骤、无前端框架依赖，GitHub Actions 只负责发布静态页面

## 使用流程

### 短链接模式（不需要 Worker）

1. 发起方在首页选择连接有效期，点击“生成邀请短链接”。
2. 页面生成压缩后的邀请短链接，点击“复制短链接”发给对方，并保持等待页面打开。
3. 接收方打开该短链接，或把链接粘贴到首页的输入框中，点击“打开并生成应答短链接”。
4. 接收方把生成的应答短链接发回邀请方。
5. 邀请方把应答短链接粘贴到等待页面的输入框中，点击“建立点对点连接”。
6. 双方浏览器建立 WebRTC 加密通道后自动进入聊天窗口。

说明：

- 短链接模式不使用 Cloudflare Worker，也不使用 TURN。
- 短链接把压缩后的 Offer / Answer、ICE 候选和临时公钥放在网址 `#i=` / `#a=` 片段中；片段不会发送给静态网站服务器。
- 短链接内容必须经双方可信渠道传递，不要公开发布。

### 一次性密钥分享（`/secret.html`）

1. 打开首页左下方的“一次性密钥分享”入口，或直接访问 `/secret.html`。线上地址是 `https://dl-xuyongqing.github.io/xuyu/secret.html`，本地地址是 `http://127.0.0.1:4173/secret.html`。
2. 输入要分享的 API Key、密码或任意敏感文本（最多 4096 字节 UTF-8，按原样加密，不去除空格或换行），选择领取有效期（5 分钟 / 1 小时 / 24 小时 / 3 天），点击“生成一次性链接”。
3. 内容在本机浏览器内用 AES-256-GCM 加密后才上传；页面上传成功后立即清空输入框，并给出一条形如 `secret.html#s=1.<id>.<key>` 的链接。
4. 通过可信渠道把链接发给对方。对方打开链接时只会看到开启页，**不会自动领取**；确认后再点击“打开并查看（仅一次）”。此时 Worker 在同一个事务中返回并删除密文，浏览器随后用 `#` 片段中的密钥在本机解密并展示。
5. 查看成功后链接立即失效；刷新或再次打开只会显示“已失效”。发送方也可在链接页点击“作废这条链接”提前销毁，未读链接到期后由 Durable Object Alarm 自动清理。

说明：

- 整条链接就是唯一凭据。任何拿到完整链接的人都可以在有效期内抢先打开一次，请不要公开发布，务必通过可信渠道发送。
- 一次性以服务器是否返回密文为准：读取请求一旦成功，即使浏览器随后解密失败或没保存下来，密文也已经删除，不能重放。若需要长期保存，请让接收方在查看时立即复制或保存。
- 明文、明文长度（精确值）和解密密钥不会发送给 Worker；Worker 能看到编号、密文、密文长度、有效期、创建/读取时间以及 Cloudflare 通常可见的网络元数据（如 IP）。链接里的 `#` 片段不会出现在 HTTP 请求、Referer 或 Worker 日志中。
- 页面没有账号和 IP 级限流；这是给个人或小范围使用的无状态分享工具，公开大流量使用前请自行增加限流 / Turnstile 等防护。

## 配置 Cloudflare Worker（仅一次性密钥分享需要）

短链接聊天不需要部署 Worker。一次性密钥分享使用独立 Worker `xuyu-api`，不影响其他服务。

配置文件位于 `worker/wrangler.jsonc`：

```jsonc
{
  "name": "xuyu-api",
  "main": "index.js",
  "compatibility_date": "2026-09-28",
  "workers_dev": true,
  "vars": {
    "ALLOWED_ORIGINS": "https://dl-xuyongqing.github.io,http://localhost:4173,http://127.0.0.1:4173"
  },
  "durable_objects": {
    "bindings": [{ "name": "SECRETS", "class_name": "Secret" }]
  },
  "migrations": [{ "tag": "v1", "new_sqlite_classes": ["Secret"] }]
}
```

不需要创建 D1 数据库、KV 或任何 TURN Secret。Worker 只为每个一次性密钥创建独立的 `Secret` Durable Object，只保存加密后的 `iv`、密文 `data` 和 `expiresAt`，不保存解密密钥，也不保存聊天内容。

### 首次部署

需要 Cloudflare 账号和 Node.js 20 或更高版本。在项目根目录执行：

```powershell
npm install
npx wrangler login
npm run worker:deploy
```

部署成功后 Wrangler 会显示：

```text
https://xuyu-api.302733788.workers.dev
```

打开下面的地址检查健康状态：

```text
https://xuyu-api.302733788.workers.dev/api/health
```

应返回：

```json
{"ok":true,"service":"xuyu-api"}
```

一次性密钥 API 位于 `POST /api/secrets`、`GET /api/secrets/:id` 和 `DELETE /api/secrets/:id`，并由 `ALLOWED_ORIGINS` 做浏览器来源校验。Worker 不提供任何 WebSocket 或信令接口。

只要账号保持 Workers Free，超出免费额度会报错，不会自动转为按量计费。不要启用 Cloudflare Realtime TURN，也不要升级为 Workers Paid。

### 自定义域名或更换账号

前端在 `site/src/config.js` 中选择一次性密钥 API 地址：本地预览使用 `http://127.0.0.1:8787/api/secrets`，线上页面使用：

```js
const SECRET_API_BASE = 'https://xuyu-api.302733788.workers.dev/api/secrets';
```

如果更换 Worker 名称、Cloudflare 账号、绑定自定义域名或修改 GitHub Pages 来源域名，需要同步修改 `SECRET_API_BASE`、`site/secret.html` 中 CSP 的 `connect-src` 和 `worker/wrangler.jsonc` 中的 `ALLOWED_ORIGINS`，然后重新执行：

```powershell
npm run worker:deploy
```

### 本地调试

打开两个终端，在项目根目录分别运行：

```powershell
npm run worker:dev
npm run serve
```

然后访问 `http://127.0.0.1:4173/`：

- 短链接聊天只需要打开 `npm run serve`，页面不连接 Worker。
- 一次性密钥分享需要同时运行 `npm run worker:dev` 和 `npm run serve`，然后访问 `http://127.0.0.1:4173/secret.html`；本地页面会自动连接本地 Worker 的 `8787` 端口。

## 部署 GitHub Pages

1. 把项目推送到 GitHub 仓库的 `main` 分支。
2. 打开仓库 **Settings → Pages**。
3. 在 **Build and deployment → Source** 中选择 **GitHub Actions**。
4. 推送到 `main` 后，工作流 `.github/workflows/deploy-pages.yml` 会发布 `site/` 目录。
5. 如果使用一次性密钥分享，确保页面来源域名已经包含在 Worker 的 `ALLOWED_ORIGINS` 中。

当前默认允许的来源是：

- `https://dl-xuyongqing.github.io`
- `http://localhost:4173`
- `http://127.0.0.1:4173`

同一个 GitHub 账号下改名或改仓库路径不会改变来源域名。如果换到其他 GitHub 用户名，需要把新的 `https://<用户名>.github.io` 加进 `ALLOWED_ORIGINS` 并重新部署 Worker。

## 本地测试

测试不需要 Cloudflare 账号或浏览器：

```powershell
npm test
```

测试覆盖紧凑短链接编解码、旧版链接解析、WebRTC 邀请 / 应答载荷校验、聊天消息校验与 ECDH / HKDF / AES-GCM 加密，以及一次性密钥的格式校验、AES-256-GCM 加解密与 AAD 绑定、UTF-8 字节上限、API 错误映射、Worker 来源校验 / CORS、过期与作废、并发读取时只有一个请求能拿到密文。

可选的浏览器端到端检查（需要已启动 `npm run worker:dev` 和 `npm run serve`，并按脚本头部说明给 Chrome/Edge 开启 `9222` 调试端口）：

```powershell
npm run verify:secret
```

该脚本用真实浏览器走完“生成 → 开启页不自动读取 → 只读取一次 → 刷新后不显示 → 二次打开 404 → 作废后 404”，并检查请求中没有明文或解密密钥、390px 手机视口不横向溢出、页面没有 CSP 报错；它还会确认首页已经不再出现短码入口，并用两个页面验证短链接聊天的双向收发。验证截图统一写到项目同级的 `verify-pic` 目录：`../verify-pic/xuyu/docs/secret-share/`（当前工作区即 `E:\github-code\verify-pic\xuyu\docs\secret-share\`），可用 `SECRET_E2E_SHOTS` 指定其他目录；截图不放进仓库。

## 网络与连接限制

项目只使用公共 STUN，不配置 TURN：

```js
const PUBLIC_STUN_URLS = Object.freeze([
  'stun:stun.cloudflare.com:3478',
  'stun:stun.l.google.com:19302'
]);
```

短链接聊天需要 WebRTC UDP / STUN 才能建立直连；开启 VPN 能连接不代表关闭 VPN 一定能连接，反之亦然。

一次性密钥分享不使用 WebRTC、STUN 或 TURN，只需要浏览器能通过 HTTPS 访问静态页面和 Worker API。

这意味着聊天连接：

- 同一局域网 / 同一 Wi-Fi 内通常可以直接连接
- 大多数家庭宽带与移动网络可通过 STUN 完成跨网直连
- 对称 NAT、运营商 CGNAT、部分公司网络、酒店网络可能无法直连
- VPN 能访问 Google 只说明 HTTPS / TCP 可用，不代表 WebRTC 的 UDP / STUN 可通
- 不支持自动重连；断线期间的消息不会补发
- 不支持群聊或一对多，只允许 1 对 1

如果连接失败，可以依次尝试：

1. 交换双方当前网络环境，确认没有拦截 UDP。
2. 关闭 VPN，或把浏览器加入 VPN 的分流 / 绕行列表。
3. 让双方连接到同一 Wi-Fi。
4. 如果必须长期在严格 VPN 或对称 NAT 下使用，需要自行部署固定成本或带流量上限的 `coturn`，不要直接启用按量计费的云 TURN。

## 安全设计

- 短链接模式把压缩后的 Offer / Answer 放在网址片段中，由用户手动复制给对方；页面不会把链接发送给静态服务器
- 聊天双方各自生成临时 ECDH P-256 密钥对，再经 HKDF-SHA-256 派生聊天 AES-256-GCM 会话密钥
- 每条聊天消息使用随机 12 字节 IV，并将会话编号作为 AAD，防止跨会话重放
- 文本消息通过 `textContent` 渲染，不拼接 HTML
- 页面不加载 CDN 或远程脚本
- 一次性密钥分享每次生成随机 128 位编号和随机 256 位 AES-GCM 密钥；随机 96 位 IV，并把编号作为 AAD，使密文不能脱离原链接被替换
- 解密密钥只存在于链接 `#` 片段和本页内存，不进入 HTTP 请求、Referer 或 Worker 日志；接收页设置 `Referrer-Policy: no-referrer` 等价的 meta、CSP 和 `Cache-Control: no-store`
- Worker 只保存密文、IV 和过期时间；`Secret.read()` 在 Durable Object 存储事务中读取并删除同一条记录，过期读取不返回密文；`alarm()` 清理到期未读项；`GET` 与 `DELETE` 的响应都不允许缓存
- 接收页不会自动读取：打开链接只渲染开启页，用户点击按钮后才请求密文；查看后立即从地址栏和浏览器历史中移除 `#` 片段，并在 `pagehide` 时清除页面里的明文
- 明文只通过 `textarea.value` 显示，不拼接到 HTML；测试用带 `<img onerror>` / `<script>` 的密钥内容验证不会执行
- 发送方上传成功后立即清空输入框；链接页支持倒计时、到期提示、手动作废

短链接本身包含连接所需的 SDP / ICE 和临时公钥，相当于一次性的连接凭据，应只通过可信渠道发给对方。连接后双方应核对安全码。Worker 不参与聊天，也不会收到 SDP、ICE 或聊天消息。

一次性密钥分享中，Worker 能看到编号、密文、密文长度、有效期、创建/读取时间以及 Cloudflare 通常可见的网络元数据（如 IP），但看不到明文和解密密钥。它不防发送方自己泄漏链接，也不提供发送者身份验证：整条链接就是唯一凭据，任何拿到完整链接的人都能在有效期内抢先打开一次。当前没有账号、IP 级限流或 Turnstile；公开大流量使用前请自行加上限流和防滥用措施。读取成功即消费，即使响应在网络中丢失或浏览器之后解密失败也无法恢复，请让接收方准备好保存。

## 零存储与一次性销毁说明

聊天页面代码不使用浏览器持久化存储，也不向任何服务器发送聊天内容。消息只保存在当前页面的 JavaScript 内存和 DOM 中；关闭、刷新或执行“结束并清除”时，会：

- 关闭 DataChannel 与 RTCPeerConnection
- 清空消息数组与消息节点
- 释放临时私钥、会话密钥与 SDP
- 清空短链接和输入框

浏览器和操作系统可能因垃圾回收、崩溃转储或交换分区而短暂保留内存副本，因此这是应用层的“零持久化”，不能等同于硬件级安全擦除。

一次短链接只允许一个发起方和一个接收方。发起方销毁、页面关闭、刷新、过期或连接成功后，旧凭据不再具有连接能力。

一次性密钥分享页同样不使用 `localStorage`、`sessionStorage`、IndexedDB 或 Cookie；但为了让接收方在到期前领取，Worker 会把**密文**暂存到对应的 `Secret` Durable Object（只存 `iv`、`data`、`expiresAt`）。密文在以下任一情况被删除：被成功读取、被发送方作废、到达有效期后被 Alarm 清理。因此它不是“服务器零存储”，而是“服务器只暂存密文、只允许读取一次”。发送方浏览器上不再保留原文；接收方查看后的明文只存在于当前页面的文本框和内存中，点击“隐藏并清除本页”、刷新或离开页面后会从页面 DOM 中移除。和所有浏览器应用一样，剪贴板、浏览器历史、崩溃转储或交换分区仍可能保留副本，不能等同于硬件级安全擦除。

## 浏览器要求

需要支持 Web Crypto API 的现代浏览器；聊天需要 WebRTC DataChannel，一次性密钥分享需要 Web Crypto 和 `fetch`：

- 新版 Chrome / Edge
- 新版 Firefox
- 新版 Safari

Web Crypto 需要安全上下文，GitHub Pages 的 HTTPS 和本地 `http://127.0.0.1` 都满足要求。

## 项目结构

```text
.
├── .github/workflows/deploy-pages.yml  # GitHub Pages 自动部署
├── site/
│   ├── index.html                      # 首页、短链接等待页与聊天界面
│   ├── secret.html                     # 一次性密钥分享页
│   ├── assets/
│   │   ├── styles.css                  # 响应式样式
│   │   └── secret.css                  # 一次性密钥分享页样式
│   └── src/
│       ├── app.js                      # 短链接流程、状态机与聊天界面
│       ├── config.js                   # 一次性密钥 API 地址与 STUN 配置
│       ├── encoding.js                 # 紧凑短链接编解码与旧版链接兼容
│       ├── crypto.js                   # ECDH / HKDF / AES-GCM
│       ├── secretshare.js              # 一次性密钥加解密、链接解析与 API 客户端
│       ├── secret.js                   # 一次性密钥分享页状态机
│       ├── protocol.js                 # 短链接载荷与聊天消息校验
│       └── webrtc.js                   # WebRTC 连接封装
├── worker/
│   ├── index.js                        # xuyu-api Worker 与 Secret Durable Object
│   └── wrangler.jsonc                  # 一次性密钥分享 Worker 配置
├── scripts/
│   ├── serve.mjs                       # 无依赖本地预览服务器
│   └── verify-secret-e2e.mjs           # 可选的真实浏览器端到端检查
├── tests/                              # Node.js 内置测试
├── package.json
└── README.md
```

## License

MIT

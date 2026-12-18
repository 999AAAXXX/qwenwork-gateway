# QwenWork Gateway

千问办公（QwenWork）双区多账号 OpenAI / Anthropic 兼容网关。国际版（`qwenwork.ai`）与国内版（`qwenwork.cn`）走同一套协议，网关按账号的 `realm` 自动路由，并带一个内置管理面板。

## 特性

- **双域账号池**：每个账号标记 `realm`（`intl` / `cn`），按域选择上游域名、客户端版本、TLS 指纹池，两域互不混用。
- **多协议入口**：`/v1/chat/completions`、`/v1/completions`、`/v1/messages`（Anthropic）、`/v1/responses`（OpenAI Responses），都支持流式。
- **双域强制路由**：`/intl/v1/*` 只走国际版，`/cn/v1/*` 只走国内版，也可以用 `X-QwenWork-Realm: intl|cn` 请求头指定。
- **账号池**：按剩余额度挑号、失败自动切号、401 自动续期、额度自动刷新与校准、会话 90 分钟自动清理。
- **缓存友好**：可选 `cache-safe`（tools 归一化、消息前缀稳定）或 `passthrough`（原样透传）。
- **管理面板**：`/admin`，看账号、额度、用量、日志、会话，支持导入账号、设备授权登录、在线改运行参数。
- **响应归一**：`/v1/models`、`/v1/sub2api/billing`、`/v1/dashboard/billing/*` 兼容常见中转站探活/余额查询。

## 快速开始

需要 Node.js 22+（`undici@8` 要求 Node >= 22.19）。

```bash
git clone <repo-url> qwenwork-gateway
cd qwenwork-gateway
npm install
mkdir -p data
QW_DIR="$PWD/data" \
QW_API_KEY="sk-qw-change-me" \
QW_ADMIN_PASS="change-me-admin" \
PORT=4021 \
node server.mjs
```

- 面板：<http://127.0.0.1:4021/admin>，登录密码就是 `QW_ADMIN_PASS`（请求头 `x-admin-pass`）。
- `QW_DIR` 是运行数据目录（账号、缓存、日志、用量），不设默认是 `/opt/qw`。

### 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `PORT` | `4021` | 监听端口 |
| `QW_BIND` | `0.0.0.0` | 监听地址，建议本机部署时设 `127.0.0.1` |
| `QW_DIR` | `/opt/qw` | 数据目录，必须已存在 |
| `QW_API_KEY` | 无（必填） | 对外 API Key，请求头 `Authorization: Bearer` |
| `QW_ADMIN_PASS` | 无（必填） | 面板密码 / 管理接口 `x-admin-pass` |
| `QW_MODE` | `cache-safe` | `cache-safe` 或 `passthrough` |
| `QW_CONNECTIONS` | `200` | 上游并发连接数 |
| `QW_QUOTA_MIN` | `10` | 账号最低可用额度阈值 |
| `QW_CREDIT_DIVISOR_INTL` | `5000` | 国际版积分换算系数 |
| `QW_CREDIT_DIVISOR_CN` | `2530` | 国内版积分换算系数（会随实测漂移，面板可在线改） |
| `QW_CACHE_BILL_RATIO` | `0.1` | 缓存命中 token 计费折算比例 |
| `QW_SESS_PER_ACC` | `1` | 每账号并发会话数 |
| `QW_SESS_IDLE_MS` | `60000` | 会话空闲回收时间 |
| `QW_QUOTA_PROBE_MS` | `600000` | 额度探测间隔 |
| `QW_FREEZE_STALE_MS` | 见源码 | `freeze_credit` 超时判定阈值 |
| `QW_MIN_MAX_TOKENS` | 见源码 | 请求里的 `max_tokens` 下限补偿 |
| `QW_TOOLS_CANONICAL` | `1` | `cache-safe` 下是否归一化 tools |
| `QW_TOOL_FREEZE` / `QW_TOOL_SNAP_MAX` | 见源码 | tools 快照冻结开关与上限 |
| `QW_SESSION_TTL_MS` / `QW_SESSION_KEEP_MS` / `QW_SESSION_SWEEP_MS` | 见源码 | 会话生命周期 |
| `QW_NEWCOMER_AUTO` / `QW_NEWCOMER_CAMPAIGN` | 见源码 | 国内版新手礼包自动领取 |
| `QW_RAW_UPSTREAM` | 关闭 | 落原始上游响应诊断 |
| `QW_SYS_DUMP` | 关闭 | 落请求归一化诊断 |

其余变量直接看 `server.mjs` 里 `process.env` 引用处。

## 账号接入

面板里「添加账号」两条路：

1. **设备授权登录**（`POST /admin/api/login/start` → `/admin/api/login/poll`）：面板给出链接，浏览器里用对应域的千问办公账号授权即可。
2. **导入令牌**：`POST /admin/api/account/import`，带 `access`（也接受 `device_token` / `token`）、可选 `refresh`、`realm`（`intl`/`cn`，不填按 token 推断）、`email`、`uid`。

账号数据只保存在 `QW_DIR/accounts.json`，里面是明文令牌，注意权限（建议 `chmod 600`）。

## API 示例

```bash
# 模型列表
curl -s http://127.0.0.1:4021/v1/models \
  -H "Authorization: Bearer sk-qw-change-me"

# OpenAI Chat（国际版）
curl -s http://127.0.0.1:4021/v1/chat/completions \
  -H "Authorization: Bearer sk-qw-change-me" \
  -H "Content-Type: application/json" \
  -d '{"model":"qwen3.8-flash","messages":[{"role":"user","content":"hi"}],"stream":true}'

# 强制走国内版
curl -s http://127.0.0.1:4021/cn/v1/chat/completions \
  -H "Authorization: Bearer sk-qw-change-me" \
  -H "Content-Type: application/json" \
  -d '{"model":"qwen3.8-flash","messages":[{"role":"user","content":"hi"}]}'

# Anthropic
curl -s http://127.0.0.1:4021/v1/messages \
  -H "x-api-key: sk-qw-change-me" \
  -H "Content-Type: application/json" \
  -H "anthropic-version: 2023-06-01" \
  -d '{"model":"qwen3.8-flash","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}'
```

## 目录结构

```
server.mjs            主服务：HTTP 入口、账号池、上游调用、面板 API
admin.html            管理面板（单文件）
cache-tools-v2.mjs    消息前缀 / 缓存观测 / usage 归一
tools-cache.mjs       tools 归一化
stream-outcome.mjs    流式响应收尾
latency-sampler.mjs   延迟采样与进程指标
cache-miss-trace.mjs  缓存未命中诊断
docs/                 详细文档
```

## 文档

| 文档 | 内容 |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | 请求路径、账号池状态机、计费模型、缓存策略、数据目录 |
| [docs/PROTOCOL.md](docs/PROTOCOL.md) | 上游双域参数、调用链、请求头、额度放行、模型表、错误语义 |
| [docs/ADMIN-API.md](docs/ADMIN-API.md) | 全部管理接口、账号导入体、设备授权流程 |
| [docs/DEPLOY.md](docs/DEPLOY.md) | systemd / Docker / nginx 部署与安全清单 |
| [docs/FAQ.md](docs/FAQ.md) | 启动、调用、额度、输出异常、账号管理、运维排障 |

## 常见疑问速查

- **502 `没有可用账号`**：池里没有能派活的号，看面板 `accountState`（`empty`/`frozen`/`archived`/停用），或请求前缀与账号 `realm` 不匹配。
- **余额还有却被判「冻结」**：`freeze_credit` 是请求中的临时预留，`busy` 是健康态；真卡住用 `clearFreeze` 清。
- **余额还有却被排除**：订阅号 `admission.bypass_balance_check=true` 时不应按阈值判死，检查 `QW_QUOTA_MIN`。
- **回复正文为空**：思考型模型吃 token，网关会抬 `max_tokens` 并回填 `reasoning_content`；要长正文就显式给大 `max_tokens`。
- **流式像一次性吐完**：反代开了缓冲，nginx 加 `proxy_buffering off;`。
- **两个实例能不能共用账号**：不能，会抢会话和一次性 `refresh_token`。

## 说明

- 项目按「自带账号、本机运行」设计，仓库内不包含任何账号、服务器地址或密钥；`QW_API_KEY` / `QW_ADMIN_PASS` 必须由使用者自己设置。
- 上游接口与模型目录由对方控制，可能随时变化；模型表、积分系数为编写时的实测快照。
- 仅供学习研究，使用前请遵守上游平台的服务条款与当地法律法规。

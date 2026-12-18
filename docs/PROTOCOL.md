# 上游协议参考

以下为编写时的实测记录。上游随时可能改动，出现异常时以抓包为准。

## 双域参数

| 维度 | 国际版 intl | 国内版 cn |
|---|---|---|
| apiBase | `https://qwenwork.ai` | `https://qwenwork.cn` |
| authBase | `https://gateway.qwenwork.ai` | `https://gateway.qwenwork.cn` |
| maasBase | `https://api1.qwenwork.ai` | `https://api1.qwenwork.cn` |
| OAuth client_id | 见 `server.mjs` 的 `REALMS.intl.oauthClientId` | 见 `REALMS.cn.oauthClientId` |
| redirect_uri | `qwenwork://` | `qwenwork-cn://` |
| 默认客户端版本 | `2.1.0` | `2.3.4` |

两域的 OAuth 参数**不能混用**，混了会被判 `INVALID_DEVICE_FLOW`。网关按账号 `realm` 取参数，指纹池也按域分离（同一 uid 在两域落到不同 TLS 组合）。

## 调用链

```
1) 建会话     POST {apiBase}/api/chat-sessions
              {agent_id, mode, channel:"qwenwork_desktop"}
              → {id, client, sandbox_status}
              mode 非法 → 422（detail.allowed 里有允许值）；并发超限 → 409

2) 签 MaaS    POST {apiBase}/api/desktop-sessions
              {session_id}
              → {access_token, ttl_ms, base_url}

3) 调模型     POST {base_url}/v1/chat/completions
              Authorization: Bearer <MaaS T2 token>
              标准 OpenAI 请求体，响应 usage 带 cached_tokens

4) 续账号     POST {authBase}/api/v1/deviceToken/refresh
5) 查额度     GET  {authBase}/api/v1/adapter/user/account-context?include=user,plan,quota,page,data_sharing
6) 查钱包     GET  {authBase}/api/v1/adapter/user/wallets
7) 查余额/放行 GET  {apiBase}/user/balance   → data.balance / data.freeze_credit / data.admission.bypass_balance_check
8) 清会话     DELETE {apiBase}/api/chat-sessions/{id}
```

## 请求头（网关侧模拟官方桌面端）

```
User-Agent: qwenwork/<版本>
X-QwenWork-Version: <版本>
X-QwenWork-Release-Version: <release>
X-QwenWork-Build: <build>
X-QwenWork-Platform: win32 | darwin | linux
X-QwenWork-Arch: x64 | arm64
X-QwenWork-Channel: qwenwork_desktop
X-QwenWork-App-Mode: <mode>
Authorization: Bearer <token>
```

MaaS 请求另带 `x-session-id` 与 `x-mm-*` 归因头。语言头 `X-QwenWork-Language` 由账号指纹决定，两域语言串不交叉。

## 额度与放行

- `plan.subscription_status`、`plan.is_subscribed` 判断订阅态。
- `quota.total` / `quota.used` 在免费版常为 `null`，只有 `quota.remaining` 有效；网关用「余额峰值 − 当前」补出已用。
- `/user/balance` 的 `admission.bypass_balance_check` 为 `true` 时，**即使余额低于阈值也允许建会话**（订阅号常见）。只看 `quotaRemaining > QUOTA_MIN` 会把这类号误杀。
- 余额为 0 的号一律排除，不参与选号。
- `freeze_credit` 是请求进行中的临时预留，跑完归零，不是处罚。判定见 `docs/ARCHITECTURE.md` 的状态机。

## 模型与倍率

`MODELS` 表是「对外模型名 → 上游档位」的映射，`PRICE_FACTOR` 是倍率，倍率取自官方 `GET /api/desktop/chat-modes` 的 `catalog[].price_factor`。官方改价或改档位后要同步这两张表，否则积分估算会偏。

当前对外模型（`/v1/models` 实际返回）：

```
qwenwork-flash          qwenwork-advanced       qwenwork-pro
qwenwork-flagship       gpt-6.1-sol             qwen3.8-flash
qwen3.8-max             qwen4-max               deepseek-v4.1-flash
deepseek-flash          glm-5.3                 glm-5.3-flash
glm-5.4                 kimi-k3.1-pro           minimax-m3.1-flash
minimax-m4              step-5                  ling-3.1-flash
deepseek-v4-pro         qwen3.8-max-preview     flash
pro
```

模型名大小写不敏感。具体能用哪些取决于账号套餐，没有权限上游会返回 403。

## 思考型模型

思考链会吃掉 token，`max_tokens` 给太小会拿回空正文。`THINKING_MODELS` 里的模型（qwen3.8 系列、qwen4-max、deepseek-v4.1-flash、glm-5.3 系列、kimi-k3.1-pro、minimax-m3.1-flash、gpt-6.1-sol）在请求 `max_tokens` 小于 `QW_MIN_MAX_TOKENS`（默认 512）时会被抬到该值。

仍然出现「有 reasoning_content、正文为空且被截断」时，网关会把预算放大 4 倍重试一次；重试后正文依旧为空但 `reasoning_content` 有内容，就把思考内容回填到正文，避免客户端看到空回复。

## 会话与清理

- 上游会话堆多了会被判异常，网关默认每 90 分钟清一次：保留正在用的 + 最近 2 小时有更新的，其余 `DELETE`。
- 每账号并发会话数由 `QW_SESS_PER_ACC`（默认 1）控制，空闲 `QW_SESS_IDLE_MS`（默认 60s）回收。
- 手动清理：`POST /admin/api/sessions/purge`，`{"dryRun": true}` 只预览。

## 客户端兼容字段

同一份 usage 会按客户端口味输出：

| 客户端 | 字段 |
|---|---|
| OpenAI / OpenRouter | `prompt_tokens_details.cached_tokens` |
| DeepSeek | `prompt_cache_hit_tokens` / `prompt_cache_miss_tokens` |
| Kimi | 顶层 `cached_tokens` |
| Anthropic | `cache_read_input_tokens` |

## 中转站兼容接口

| 路由 | 用途 |
|---|---|
| `GET /`、`GET /v1`、`GET /v1/health`、`GET /health`、`GET /api/status` | 探活 |
| `GET /v1/sub2api/billing`、`/api/sub2api/billing`、`/sub2api/billing` | 余额 |
| `GET /v1/dashboard/billing/subscription`、`/v1/dashboard/billing/usage`、`/api/billing`、`/billing` | 余额 |
| `GET /v1/models` | 模型列表 |

## 错误语义

| 场景 | 返回 |
|---|---|
| 未带/错误 API Key | `401 invalid_api_key` |
| 池内无可用账号 | `502` `没有可用账号（池内 N 个，均不在可用状态）` |
| 上游额度不足 | 换号；全池都不行 → 502 |
| 上游 5xx | 换号重试，超过重试上限后 502 |
| 未知路径 | `404 not found` |
# 架构说明

## 组成

```
客户端（Claude Code / Codex / Chatbox / DSH / OpenWebUI / 中转站）
        │  OpenAI / Anthropic / Responses 协议
        ▼
┌──────────────────────────────────────────────────────────┐
│ server.mjs                                               │
│                                                          │
│  1. 路由层    /v1/*  /intl/v1/*  /cn/v1/*  /admin/api/*  │
│  2. 协议层    OpenAI ↔ Anthropic ↔ Responses 互转        │
│  3. 账号池    realm 分组 · 选号 · 冷却 · 续期 · 额度刷新 │
│  4. 上游层    按 realm 取域名/版本/TLS 指纹，MaaS 调用   │
│  5. 观测层    usage / latency / cache 命中 / gw.log      │
└──────────────────────────────────────────────────────────┘
        │
        ▼
qwenwork.ai（国际版） / qwenwork.cn（国内版）
```

辅助模块：

| 文件 | 职责 |
|---|---|
| `cache-tools-v2.mjs` | 消息前缀归一、缓存命中观测、usage 归一（多客户端字段兼容） |
| `tools-cache.mjs` | tools 定义归一化与快照冻结 |
| `stream-outcome.mjs` | 流式响应收尾、错误分类 |
| `latency-sampler.mjs` | 延迟采样、进程指标 |
| `cache-miss-trace.mjs` | 缓存未命中诊断落盘 |
| `admin.html` | 单文件面板 |

## 一次请求的完整路径

1. **鉴权**：`/v1*` 校验 `Authorization: Bearer` 或 `x-api-key`，不等即 401。
2. **域解析**：路径前缀 `/intl/` `/cn/`，或请求头 `X-QwenWork-Realm`，都没有则按账号池默认（国际版优先）。
3. **协议识别**：`/v1/chat/completions`、`/v1/completions`、`/v1/messages`、`/v1/responses` 分别进入对应处理函数。
4. **请求整形**（`cache-safe` 模式下）：tools 归一化、消息前缀稳定化、`max_tokens` 补偿。
5. **选号**：从该 realm 的账号池里，按「有额度、未冷却、未耗尽、未手动禁用」筛出候选，优先剩余额度高、失败少的；有会话绑定时优先沿用同一账号（保持上游上下文与缓存）。
6. **建会话**：上游 `POST /api/chat-sessions` 建会话 → `POST /api/desktop-sessions` 换 MaaS T2 令牌（带 TTL），缓存复用；失败按错误类型处理。
7. **调上游**：`POST {maasBase}/v1/chat/completions`，带 T2 Bearer、`x-session-id` 与 `x-mm-*` 归因头。
8. **失败处理**：
   - 401 → 刷新账号 token 后重试；
   - 429 → 只冷却「账号 × 模型」；
   - 5xx / 上游故障 → 换号重试；
   - 额度不足 → 标记该号耗尽，换号；
   - 已向客户端写过字节 → 绝不重试（避免重复输出）。
9. **回写观测**：usage 落 `usage.jsonl`，延迟落 `latency.jsonl`，缓存命中记 `cache.json`，账号统计进 `stats.json`。

## 账号池与状态机

账号字段（`accounts.json` 单条）核心项：

| 字段 | 含义 |
|---|---|
| `realm` | `intl` / `cn` |
| `access` / `refresh` | 设备令牌与刷新令牌（明文，注意文件权限） |
| `accessExpires` | access token 到期时间（毫秒） |
| `quotaRemaining` / `quotaTotal` / `quotaUsed` | 额度快照，`total`/`used` 上游常为 null，靠基线差推算 |
| `quotaBaseline` | 见过的余额峰值，用于算真实消耗 |
| `quotaExceeded` | 已耗尽标记 |
| `freezeCredit` / `freezeAt` | 上游请求中的临时预留积分 |
| `enabled` / `disabledBy` | 启用状态；`disabledBy === 'manual'` 表示人工关闭，自愈不会碰它 |
| `failCount` / `cooldownUntil` | 连续失败与冷却截止 |
| `archived` | 回收站，选号时跳过 |

面板上的综合状态（`accountState`）优先级：`archived` > `frozen` > `busy` > `empty` > `ok`。

- **busy**：有请求在跑、积分被临时预留，**正常态**，照常派活。
- **frozen**：预留超时未释放，或余额见底还挂着冻结，才判异常。
- **empty**：额度耗尽（`quotaExceeded` 或剩余 ≤ 0）。
- **ok**：可派活。

自愈：定时探活会重查额度，额度回来了自动解禁；**唯一的例外是人工禁用**（`disabledBy === 'manual'`）。

## 计费模型

上游只给 token 数，不给积分消耗，所以本地反推：

```
计费 token = 未命中输入 + 缓存命中 × CACHE_BILL_RATIO(0.1) + 输出
积分       = 计费 token × 模型倍率 ÷ 域系数
```

- 域系数分开：`QW_CREDIT_DIVISOR_INTL`（默认 5000）、`QW_CREDIT_DIVISOR_CN`（默认 2530）。两域定价不同，混用会把系数拽偏。
- 系数会自动校准：每次刷新额度按「同窗口加权 token ÷ 真实扣减」反推真实系数，EMA 平滑（旧 0.6 / 新 0.4），结果写 `calib.json`，面板可看 `samples` 与当前值。
- 模型倍率表在 `MODELS`/`PRICE_FACTOR` 里，官方改价后要手工同步。

## 缓存策略

上游按请求前缀命中提示词缓存，命中部分约为未命中价的 1/10。网关两种模式：

| 模式 | 行为 | 适用 |
|---|---|---|
| `cache-safe`（默认） | tools 归一化 + 快照冻结、消息前缀稳定化，改动请求换取高命中 | 长对话、编码代理 |
| `passthrough` | 一个字不改，原样透传 | 需要与官方客户端字节级一致时 |

代价：`cache-safe` 会改写 tools 字段，若客户端依赖严格的工具定义回显，用 `passthrough`。

## 数据目录

```
$QW_DIR/
  accounts.json     账号池（明文令牌）
  stats.json        账号与全局统计
  cache.json        缓存命中账本
  cache-prefixes.json 前缀观察
  usage.jsonl       每次调用的 token/耗时
  latency.jsonl     延迟采样
  sessions.json     上游会话映射
  calib.json        系数校准结果
  gw.log            运行日志
  machine-id.json   按域持久化的机器标识
```

`raw-upstream.log` / `cache-miss-diagnostic.jsonl` 只在开诊断变量时生成，体积增长快。
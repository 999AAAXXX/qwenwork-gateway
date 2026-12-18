# 常见问题

## 启动类

**进程一秒就退出**

没设 `QW_API_KEY` 或 `QW_ADMIN_PASS`。两个都是必填，缺一个直接 `exit 1`，stderr 会写「缺少必需的环境变量」。

**报 `EACCES` 或写不了文件**

`QW_DIR` 目录不存在或不可写。默认值 `/opt/qw` 在非 root 环境通常写不进去，显式指定一个可写目录。

**`/admin` 返回 404 `admin.html missing`**

面板文件没跟着走。`admin.html` 要和 `server.mjs` 放同一目录（或放 `$QW_DIR/gw/`）。用 Release 包整目录解压，别只拷单个 `.mjs`。

**systemd 状态 203/EXEC**

`ExecStart` 里的 node 路径不对。用 `which node` 的结果。

## 调用类

**502 `没有可用账号（池内 N 个，均不在可用状态）`**

池里没有能派活的号。逐项排查：

1. 面板「账号」页看 `accountState`：`empty` 是额度耗尽，`frozen` 是冻结，`archived` 在回收站，`disabled` 是停用；
2. 检查是否所有号都 `quotaExceeded`；
3. 检查账号 `realm` 和请求前缀对不对——用 `/cn/v1/*` 但池里只有 intl 号，也会报这个。

**401 `invalid_api_key`**

请求头里的 key 和 `QW_API_KEY` 不一致。Anthropic 客户端用 `x-api-key`，OpenAI 客户端用 `Authorization: Bearer`，两种都支持。

**429 / 上游限流**

网关只会冷却「该账号 × 该模型」（`QW_MODEL_COOLDOWN_MS` 逻辑），不会整号报废。加号或换模型即可；持续 429 说明该号该模型被上游限了。

**503 / `upstream_queued` 之类**

上游排队，不是本地问题，网关会重试。排队严重时换号或换时段。

## 额度与积分

**积分显示和上游对不上**

上游只给 token 不给积分，网关按 `计费 token × 倍率 ÷ 域系数` 反推。系数会漂移，看面板 `creditDivisor` 和 `creditCalib.samples`；样本少时偏差大，多跑几次会自动收敛。也可以手动改：

```bash
curl -X POST http://127.0.0.1:4021/admin/api/runtime \
  -H "x-admin-pass: your-pass" -H "Content-Type: application/json" \
  -d '{"creditDivisor":{"intl":5000,"cn":2530}}'
```

**账号「冻结」了但余额还有**

`freeze_credit` 是请求进行中的临时预留，正常几十秒就归零。判 `busy` 是健康态；只有预留超 `QW_FREEZE_STALE_MS` 还挂着、或余额见底才算真 `frozen`。真卡住了用面板或接口清：

```bash
curl -X POST http://127.0.0.1:4021/admin/api/account \
  -H "x-admin-pass: your-pass" -H "Content-Type: application/json" \
  -d '{"action":"clearFreeze","email":"某个账号"}'
```

**余额明明还有，却被排除派活**

看 `/user/balance` 的 `admission.bypass_balance_check`。订阅号通常是 `true`，余额低于阈值也能建会话；如果网关只按阈值判断就会误杀。确认 `QW_QUOTA_MIN`（默认 10）是不是设太高。

**国际版号 700 积分一夜归零**

大 prompt 请求一次能烧掉数十万 token，按倍率折算很快见底。看 `usage.jsonl` 里哪次请求的 `prompt` 特别大。不是封号：`blocked=false`、`is_active=true`，重建会话会报 `402 INSUFFICIENT_RESOURCES`。

## 输出异常

**回复正文为空，只有思考内容**

思考型模型先把 token 花在思考链上。网关会把 `max_tokens` 抬到 `QW_MIN_MAX_TOKENS`（默认 512），被截断还会放大 4 倍重试；仍为空时把 `reasoning_content` 回填到正文。要更长的正文就显式给大一点的 `max_tokens`。

**流式像一次性吐完**

反代缓冲了。nginx 加 `proxy_buffering off; proxy_cache off;`。

**客户端读不到模型列表**

`/v1/models` 返回的是标准 `{"object":"list","data":[...]}`。如果客户端要求额外字段（`context_length` 等），在本项目里是简化版，需要的话自己补 `MODELS` 输出。

**缓存命中率低**

- 用 `cache-safe` 模式（默认），`passthrough` 命中率通常更低；
- 客户端每次请求改动 tools / system 前缀会打断命中，看 `cache.json` 与 `cache-miss-diagnostic.jsonl`（开 `QW_SYS_DUMP=1`）定位；
- 不要为了命中回填旧提示词——改变前缀就是新的计算上下文。

## 账号管理

**两个网关同时跑同一批账号会怎样**

会互相抢会话和缓存，还可能并发消耗同一条 `refresh_token`（一次性令牌），导致互相把对方踢下线。**同一批账号只跑一个网关实例。**

**手动禁用的号为什么不会自己恢复**

`disable` 会打 `disabledBy: manual`，自愈逻辑故意跳过它。其他原因失活的号（额度耗尽、连续失败）会在定时探活时自动恢复。

**导入令牌报 `cannot resolve identity from token`**

令牌解不出 uid，且请求里也没给 `email`。补上 `email` 或换一个完整 token。

**设备授权登录卡在轮询**

浏览器里没完成确认，或授权链接过期。重新 `login/start` 一次。两域的 OAuth 参数不同，`realm` 选错会得到 `INVALID_DEVICE_FLOW`。

## 运维

**日志文件涨得太快**

`gw.log`、`usage.jsonl`、`latency.jsonl` 不自动轮转。用 logrotate 或定时截断：

```bash
truncate -s 0 $QW_DIR/gw.log
```

**上游会话越积越多**

默认每 90 分钟清理一次，保留正在用的与近 2 小时有更新的。手动：

```bash
curl -X POST http://127.0.0.1:4021/admin/api/sessions/purge \
  -H "x-admin-pass: your-pass" -H "Content-Type: application/json" \
  -d '{"keepHours":2}'
```

**想抓上游原始响应**

`QW_RAW_UPSTREAM=1`，落 `raw-upstream.log`。调试完记得关，体积增长很快。
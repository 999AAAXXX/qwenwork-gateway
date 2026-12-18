# 管理接口

所有接口都在 `/admin/api/*` 下，鉴权用请求头 `x-admin-pass: <QW_ADMIN_PASS>`（也接受 `?pass=`，不推荐）。密码不对返回 `401 {"error":"unauthorized"}`。

面板 http://127.0.0.1:4021/admin 用的就是这些接口。

## 只读

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/admin/api/state` | 账号池全量状态、额度、冻结、统计、配置快照（面板主数据源） |
| GET | `/admin/api/cache` | 缓存账本摘要 |
| GET | `/admin/api/recent` | 最近调用 |
| GET | `/admin/api/logs` | 运行日志 |
| GET | `/admin/api/sessions` | 上游会话列表 |
| GET | `/admin/api/concurrency` | 当前并发 |
| GET | `/admin/api/runtime` | 当前运行参数（模式、并发、系数等） |
| GET | `/admin/api/config` | 持久化配置 `config.json` |

## 运行参数

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/admin/api/runtime` | 热改运行参数 |
| POST | `/admin/api/concurrency` | 单独改上游并发连接数（1~2000） |
| POST | `/admin/api/quota/refresh` | 立即刷新全池额度 |
| POST | `/admin/api/sessions/purge` | 清理上游会话 |
| POST | `/admin/api/cache/clear` | 清缓存账本 |
| POST | `/admin/api/sessions/clear` | 清本地会话映射 |
| POST | `/admin/api/config` | 写持久化配置 |

`POST /admin/api/runtime` 请求体（字段都可选）：

```json
{
  "mode": "cache-safe",          // cache-safe | passthrough
  "sessPerAcc": 1,               // 1..50
  "sessIdleMs": 60000,           // 1000..3600000
  "connections": 200,            // 1..2000
  "creditDivisor": { "intl": 5000, "cn": 2530 }
}
```

`POST /admin/api/sessions/purge`：

```json
{ "dryRun": true }                     // 只预览
{ "keepHours": 2 }                     // 真删，保留近 2 小时
{ "email": "someone@example.com" }     // 只清某个账号
```

## 账号

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/admin/api/account` | 账号操作（见下） |
| POST | `/admin/api/account/import` | 导入账号（最常用） |
| POST | `/admin/api/login/start` | 发起设备授权登录，返回授权链接 |
| GET | `/admin/api/login/poll?flowId=...` | 轮询授权结果 |

`POST /admin/api/account/import` 请求体：

```json
{
  "realm": "intl",              // intl | cn，不填按 token 推断
  "access": "<access token>",   // 别名 device_token / token
  "refresh": "<refresh token>", // 可选
  "email": "可选",
  "uid": "可选",
  "name": "可选",
  "syncQuota": true             // 导入后是否立即查额度
}
```

返回 `{"ok":true,"action":"add|update","email":...,"uid":...,"quota":...,"total":N}`。

常见错误：

| 返回 | 原因 |
|---|---|
| `400 missing access` | 没给令牌 |
| `400 cannot resolve identity from token` | 令牌解不出 uid 也没给 email |

`POST /admin/api/account` 的 `action` 取值：

| action | 作用 |
|---|---|
| `enable` / `disable` | 手动启停（`disable` 会打 `disabledBy: manual`，自愈不会自动救回） |
| `delete` | 从池里删除 |
| `clearFreeze` | 清掉陈旧冻结标记（`freeze_credit` 卡住时用） |
| `refreshQuota` | 刷新单个账号额度 |
| `refreshToken` | 手动续期 |
| `archive` / `unarchive` | 进回收站 / 恢复 |

## 设备授权登录

```bash
# 1) 发起
curl -s -X POST http://127.0.0.1:4021/admin/api/login/start \
  -H 'x-admin-pass: your-pass' -H 'Content-Type: application/json' \
  -d '{"realm":"intl"}'

# 2) 把返回的 url 在浏览器打开、登录确认

# 3) 轮询
curl -s 'http://127.0.0.1:4021/admin/api/login/poll?flowId=<上一步的 flowId>' \
  -H 'x-admin-pass: your-pass'
```

## 对外 API 鉴权

`/v1/*` 只认 `QW_API_KEY`：

```bash
curl -s http://127.0.0.1:4021/v1/models -H "Authorization: Bearer $QW_API_KEY"
curl -s http://127.0.0.1:4021/v1/models -H "x-api-key: $QW_API_KEY"     # Anthropic 客户端写法
```
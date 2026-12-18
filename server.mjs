/**
 * QwenWork 国际版网关 v6（完整重写）
 *
 * ═══ 已实测确认的协议 ═══════════════════════════════════════════
 * 建会话  POST https://qwenwork.ai/api/chat-sessions
 *         {agent_id, mode, channel:"qwenwork_desktop"} → {id, client, sandbox_status}
 *         非法 mode → 422 + detail.allowed；并发 → 409
 * 签密钥  POST https://qwenwork.ai/api/desktop-sessions {session_id}
 *         → {access_token, ttl_ms:7200000, base_url:"https://api1.qwenwork.ai"}
 * 调模型  POST {base_url}/v1/chat/completions  Bearer <maas token>
 *         标准 OpenAI，返回 usage 含 cached_tokens
 * 续账号  POST https://gateway.qwenwork.ai/api/v1/deviceToken/refresh
 * 查额度  GET  https://gateway.qwenwork.ai/api/v1/adapter/user/account-context?include=user,plan,quota,page,data_sharing
 *
 * ═══ 缓存真相（实测）═══════════════════════════════════════════
 * 上游缓存以实际 usage 为准；历史样本支持天然前缀命中，不保证跨账户、TTL 或无限容量。
 * 网关保持消息内容、角色、顺序；只做哈希观察与明确会话亲和性。
 * 改变前缀会产生新的计算上下文，禁止为了命中率回填旧提示词。
 *
 * ═══ 多客户端兼容字段 ══════════════════════════════════════════
 * OpenAI/OpenRouter : prompt_tokens_details.cached_tokens
 * DeepSeek         : prompt_cache_hit_tokens / prompt_cache_miss_tokens
 * Kimi             : cached_tokens（顶层）
 * Anthropic        : cache_read_input_tokens
 *
 * ═══ 中转站兼容（sub2api / one-api / new-api）══════════════════
 * GET  /v1/sub2api/billing, /v1/dashboard/billing/*  → 余额
 * GET  /, /v1, /v1/health                            → 探活
 * GET  /v1/models                                    → 模型列表
 * POST /v1/chat/completions | /v1/completions        → OpenAI
 * POST /v1/messages                                  → Anthropic
 * POST /v1/responses                                 → OpenAI Responses
 */
import http from 'node:http'
import fs from 'node:fs'
import zlib from 'node:zlib'
import path from 'node:path'
import { randomUUID, createHash } from 'node:crypto'
import { Agent, setGlobalDispatcher, fetch as ufetch } from 'undici'
import { CACHE_POLICY, PrefixObserver, conversationKey as convKeyOf, requestFingerprint as sentFingerprint, normalizeUsage, anthropicUsage, splitVolatileSystem, normalizeUserText } from './cache-tools-v2.mjs'
import { normalizeTools } from './tools-cache.mjs'
import { relayStream } from './stream-outcome.mjs'
import { latencyWriter, sampleProcess, traceInference } from './latency-sampler.mjs'
import { CacheMissTrace, createTraceWriter } from './cache-miss-trace.mjs'
const SPLIT_VOLATILE = false
// ── 双模式 ──
// cache-safe ：tools 归一化 + 快照冻结 + messages 归一（缓存命中高，但改动请求内容）
// passthrough：原样透传，一个字不改（与真实客户端发出的完全一致）
let GATEWAY_MODE = String(process.env.QW_MODE || 'cache-safe').toLowerCase() === 'passthrough'
  ? 'passthrough' : 'cache-safe'
let CANONICAL_TOOLS = process.env.QW_TOOLS_CANONICAL !== '0'
const cacheObserver = new PrefixObserver()

/**
 * 上游并发上限
 * connections 决定同时打上游的最大连接数；可用热更新接口在线调整。
 */
let CONNECTIONS = Number(process.env.QW_CONNECTIONS || 200)
function makeDispatcher(n) {
  return new Agent({
    keepAliveTimeout: 120000,
    keepAliveTimeoutThreshold: 4000,
    connections: Math.max(1, Math.min(2000, n)),
    pipelining: 1,
  })
}
setGlobalDispatcher(makeDispatcher(CONNECTIONS))

// ── TLS 指纹池：每个账号按 hash 落到不同 TLS 参数组合，避免全体同一 JA3 ──
const TLS_PROFILES = [
  { ciphers: 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305',
    ecdhCurve: 'X25519:P-256:P-384', sigalgs: 'ECDSA+SHA256:RSA-PSS+SHA256:ECDSA+SHA384:RSA-PSS+SHA384', minVersion: 'TLSv1.2' },
  { ciphers: 'TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384',
    ecdhCurve: 'P-256:X25519:P-384', sigalgs: 'RSA-PSS+SHA256:ECDSA+SHA256:RSA-PSS+SHA384', minVersion: 'TLSv1.2' },
  { ciphers: 'TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256',
    ecdhCurve: 'X25519:P-384:P-256', sigalgs: 'ECDSA+SHA384:RSA-PSS+SHA384:ECDSA+SHA256', minVersion: 'TLSv1.2' },
  { ciphers: 'TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384',
    ecdhCurve: 'P-384:P-256:X25519', sigalgs: 'RSA-PSS+SHA512:RSA-PSS+SHA256:ECDSA+SHA384', minVersion: 'TLSv1.2' },
]
function makeTlsAgent(p) {
  return new Agent({
    keepAliveTimeout: 120000,
    keepAliveTimeoutThreshold: 4000,
    connections: 80,
    pipelining: 1,
    connect: { ...p },
  })
}
// TLS 指纹池按域独立：国内版用不同排列，同一账号在两域不会共用同一条 TLS 通道
const TLS_POOLS = {
  intl: TLS_PROFILES.map(makeTlsAgent),
  cn: [2, 0, 3, 1].map((i) => makeTlsAgent(TLS_PROFILES[i])),
}
const tlsAgents = TLS_POOLS.intl   // 兼容旧引用
function tlsPool(a) { return TLS_POOLS[realmOf(a)] || TLS_POOLS.intl }
// 每账号一套独立 TLS Agent：避免多个账号共用同一条 TCP/HTTP2 连接。
// 原来 pool[fpIdx % pool.length] 会撞车，两个号落到同一个 agent 时上游能看到
// 同一条连接上出现两个账号的 token —— 强关联特征。
const _acctAgents = new Map()

function tlsProfileFor(a) {
  const n = fpIdx(a)
  if (realmOf(a) === 'cn') return TLS_PROFILES[[2, 0, 3, 1][n % 4]]
  return TLS_PROFILES[n % TLS_PROFILES.length]
}

function agentFor(a) {
  const key = realmOf(a) + '|' + String((a && (a.id || a.uid || a.email)) || '')
  let ag = _acctAgents.get(key)
  if (!ag) {
    ag = makeTlsAgent(tlsProfileFor(a))
    _acctAgents.set(key, ag)
  }
  return ag
}

/** 热替换连接池，不重启进程 */
function setConnections(n) {
  const v = Math.max(1, Math.min(2000, Number(n) || 200))
  CONNECTIONS = v
  try {
    setGlobalDispatcher(makeDispatcher(v))
    log('info', '并发上限已调整（热更新）', { connections: v })
    return { ok: true, connections: v }
  } catch (e) {
    log('error', '并发上限调整失败', { err: String(e.message || e).slice(0, 80) })
    return { ok: false, error: String(e.message || e).slice(0, 120) }
  }
}

// ── 配置 ──────────────────────────────────────────────────
const DIR = process.env.QW_DIR || '/opt/qw'
const writeLatency = latencyWriter(path.join(DIR, 'latency.jsonl'))
const missTrace = new CacheMissTrace(createTraceWriter(DIR))
const PORT = Number(process.env.PORT || 4021)
// ── 双域配置：国际版 / 国内版 ─────────────────────────────
// 每个账号带 realm 字段（intl|cn），所有上游请求按 realm 取对应域名；
// 指纹池也按 realm 分离，同一 uid 在两个域落到完全不同的指纹组合，互不关联。
const REALMS = {
  intl: {
    key: 'intl', label: '国际版',
    apiBase: 'https://qwenwork.ai',
    authBase: 'https://gateway.qwenwork.ai',
    maasBase: 'https://api1.qwenwork.ai',
    // OAuth 设备授权参数（两域不同，混用会被判 INVALID_DEVICE_FLOW）
    oauthClientId: 'cc65e5fc-05bd-4f5d-a4e8-0df19aa3d75a',
    oauthRedirect: 'qwenwork://',
    // 国际版客户端实测版本
    clientVer: '2.1.0',
    clientRel: '2.1.0-26120204',
  },
  cn: {
    key: 'cn', label: '国内版',
    apiBase: 'https://qwenwork.cn',
    authBase: 'https://gateway.qwenwork.cn',
    maasBase: 'https://api1.qwenwork.cn',
    oauthClientId: 'e883ade2-e6e3-4d6d-adf7-f92ceff5fdcb',
    oauthRedirect: 'qwenwork-cn://',
    // 国内版客户端实测版本
    clientVer: '2.3.4',
    clientRel: '2.3.4-26113001',
  },
}
const REALM_KEYS = Object.keys(REALMS)
function realmOf(a) {
  const r = String((a && a.realm) || '').toLowerCase()
  return REALMS[r] ? r : 'intl'
}
function realmCfg(a) { return REALMS[realmOf(a)] }

// 机器标识：同一台机器在同一域固定不变（原实现每次随机，等于每次都是新设备）
const MACHINE_FILE = path.join(DIR, 'machine-id.json')
let machineIds = {}
try { machineIds = readJson(MACHINE_FILE, {}) || {} } catch { machineIds = {} }
function machineIdOf(realm) {
  const r = REALMS[realm] ? realm : 'intl'
  if (!machineIds[r]) {
    machineIds[r] = randomUUID()
    try { writeJson(MACHINE_FILE, machineIds) } catch {}
  }
  return machineIds[r]
}

// 兼容旧引用（默认国际版）
const API_BASE = REALMS.intl.apiBase
const AUTH_BASE = process.env.QW_AUTH_BASE || REALMS.intl.authBase
const API_KEY = process.env.QW_API_KEY || ''
const ADMIN_PASS = process.env.QW_ADMIN_PASS || ''
const AGENT_ID = process.env.QW_AGENT_ID || '7270e986-63e5-3c79-aeca-ffbd92bdef83'
const CHANNEL = process.env.QW_CHANNEL || 'qwenwork_desktop'
const CLIENT_VER = process.env.QW_CLIENT_VER || '2.0.0'
const CLIENT_REL = process.env.QW_CLIENT_REL || '2.0.0-26111901'
if (!API_KEY || !ADMIN_PASS) {
  console.error('缺少必需的环境变量：QW_API_KEY 和 QW_ADMIN_PASS 都必须设置')
  process.exit(1)
}

const F = {
  accounts: path.join(DIR, 'accounts.json'),
  stats: path.join(DIR, 'stats.json'),
  cache: path.join(DIR, 'cache.json'),
  usage: path.join(DIR, 'usage.jsonl'),
  log: path.join(DIR, 'gw.log'),
  config: path.join(DIR, 'config.json'),
  calib: path.join(DIR, 'calib.json'),
  sessions: path.join(DIR, 'sessions.json'),
}

// 对外模型 → 上游真实 key
const MODELS = {
  'qwenwork-flash':      { mode: 'flash',              up: 'qwen3.8-flash',      label: '标准 Flash' },
  'qwenwork-advanced':   { mode: 'advanced',           up: 'glm-5.3',            label: '高级 Advanced' },
  'qwenwork-pro':        { mode: 'pro',                up: 'gpt-6.1-sol',        label: 'Pro' },
  'qwenwork-flagship':   { mode: 'pro',                up: 'gpt-6.1-sol',        label: '旗舰' },
  'gpt-6.1-sol':         { mode: 'pro',                up: 'gpt-6.1-sol',        label: 'GPT-6.1-Sol' },
  'qwen3.8-flash':       { mode: 'qwen3.8-flash',      up: 'qwen3.8-flash',      label: 'Qwen3.8-Flash' },
  'qwen3.8-max':         { mode: 'qwen3.8-max',        up: 'qwen3.8-max',        label: 'Qwen3.8-Max' },
  'qwen4-max':           { mode: 'qwen4-max',          up: 'qwen4-max',          label: 'Qwen4-Max' },
  'deepseek-v4.1-flash': { mode: 'deepseek-flash',     up: 'deepseek-v4.1-flash', label: 'DeepSeek-V4.1-Flash' },
  'deepseek-flash':      { mode: 'deepseek-flash',     up: 'deepseek-v4.1-flash', label: 'DeepSeek-V4.1-Flash' },
  'glm-5.3':             { mode: 'glm-5.3',            up: 'glm-5.3',            label: 'GLM-5.3' },
  'glm-5.3-flash':       { mode: 'glm-5.3-flash',      up: 'glm-5.3-flash',      label: 'GLM-5.3-Flash' },
  'kimi-k3.1-pro':       { mode: 'kimi-k3.1-pro',      up: 'kimi-k3.1-pro',      label: 'Kimi-K3.1-Pro' },
  'minimax-m3.1-flash':  { mode: 'minimax-m3.1-flash', up: 'minimax-m3.1-flash', label: 'MiniMax-M3.1-Flash' },
  'minimax-m4':          { mode: 'minimax-m4',         up: 'minimax-m4',         label: 'MiniMax-M4' },
  // ── 2026-12-02 按官方 chat-modes 目录补齐（此前缺这 5 个）──
  'glm-5.4':             { mode: 'glm-5.4',            up: 'glm-5.4',            label: 'GLM-5.4' },
  'step-5':              { mode: 'step-5',             up: 'step-5',             label: 'Step-5' },
  'ling-3.1-flash':      { mode: 'ling-3.1-flash',     up: 'ling-3.1-flash',     label: 'Ling-3.1-Flash' },
  'deepseek-v4-pro':     { mode: 'deepseek-v4-pro',    up: 'deepseek-v4-pro',    label: 'DeepSeek-V4-Pro' },
  'qwen3.8-max-preview': { mode: 'qwen3.8-max-preview', up: 'qwen3.8-max-preview', label: 'Qwen3.8-Max' },
  // 官方聚合档别名：flash = 标准（qwen3.8-flash，会员限免）
  'flash':               { mode: 'flash',              up: 'qwen3.8-flash',      label: '标准（会员限免）' },
  'pro':                 { mode: 'pro',                up: 'gpt-6.1-sol',        label: '高级' },
}
// ── 积分估算 ──────────────────────────────────────────────
// 上游 usage 只给 token，不给积分；额度差异实测反推：
//   qwen3.8-flash(因子0.1) 308tok≈0.0059, 658tok≈0.0112
//   qwen4-max(因子1.4)     333tok≈0.0975  → 16.2x，与因子比 14x 相符
// 拟合：credits = total_tokens * price_factor / 5000
// 官方 /api/desktop/chat-modes 下发的 price_factor（2026-12 快照）：
//   flash 0.1 / pro 1 / qwen4-max 1.6 / qwen3.8-max 1.8 / qwen3.8-flash 0.1
//   minimax-m3.1-flash 0 / step-5 0.7 / glm-5.4 1.2 / ling-3.1-flash 0.1
//   deepseek-flash 0.1 / deepseek-v4-pro 0.2 / glm-5.3 1.2 / glm-5.3-flash 0.2
//   kimi-k3.1-pro 2.4
const PRICE_FACTOR = {
  'qwen3.8-flash': 0.1,
  'qwen3.8-max': 1.8,
  'qwen4-max': 1.6,
  'glm-5.3': 1.2,
  'glm-5.3-flash': 0.2,
  'glm-5.4': 1.2,
  'gpt-6.1-sol': 1,
  'deepseek-v4.1-flash': 0.1,
  'deepseek-flash': 0.1,
  'deepseek-v4-pro': 0.2,
  'kimi-k3.1-pro': 2.4,
  'minimax-m3.1-flash': 0.8,
  'minimax-m4': 0.64,
  'step-5': 0.7,
  'ling-3.1-flash': 0.1,
  'qwen3.8-max-preview': 1.8,
}
// ── 分域计费 ─────────────────────────────────────────────
// 国际版(qwenwork.ai) 与国内版(qwenwork.cn) 是两套独立定价，系数必须分开校准，
// 否则用量大的那个域会把系数往自己那边拽，两边都不准。
// 初值来自实测反推：CN 域 92 条真实请求，Σ权重 394,451 / Σ真实 41.2367 ≈ 9566
// （PRICE_FACTOR 校正到官方值后）。INTL 域暂无实测样本，先用 5000 待校准。
const CREDIT_DIVISORS = {
  intl: Number(process.env.QW_CREDIT_DIVISOR_INTL || process.env.QW_CREDIT_DIVISOR || 5000),
  cn: Number(process.env.QW_CREDIT_DIVISOR_CN || 2530),
}
let CREDIT_CALIB = { intl: null, cn: null }
try {
  const _c = readJson(F.calib, null)
  if (_c && typeof _c === 'object') {
    // 兼容旧的扁平结构（单一 divisor），迁移到两域同值
    if (Number(_c.divisor) > 0 && !_c.intl && !_c.cn) {
      const d = Number(_c.divisor)
      CREDIT_DIVISORS.intl = d
      CREDIT_DIVISORS.cn = d
      CREDIT_CALIB = { intl: _c, cn: _c }
    } else {
      for (const r of ['intl', 'cn']) {
        const v = _c[r]
        if (v && Number(v.divisor) > 0) {
          CREDIT_DIVISORS[r] = Number(v.divisor)
          CREDIT_CALIB[r] = v
        }
      }
    }
  }
} catch {}

/** 取该域的换算系数 */
function divisorOf(realm) {
  const r = REALMS[realm] ? realm : 'intl'
  const d = Number(CREDIT_DIVISORS[r])
  return d > 0 ? d : 5000
}

// 同名模型在两域可能不同价，这里可单独覆盖；没列的回落全局表
const PRICE_FACTOR_REALM = {
  cn: {},
  intl: {},
}
function factorOf(upstream, realm) {
  const t = PRICE_FACTOR_REALM[REALMS[realm] ? realm : 'intl']
  if (t && typeof t[upstream] === 'number') return t[upstream]
  return PRICE_FACTOR[upstream]
}

// 缓存命中部分的计费系数：命中 token 不按全价算。
// DeepSeek / Qwen 的缓存命中价约为未命中的 1/10，这里取 0.1。
// 该系数只决定「请求之间怎么分摊」，总量仍由 CREDIT_DIVISOR 按真实余额校准兜底，
// 所以取值偏差会被校准吸收，不会系统性多算或少算。
const CACHE_BILL_RATIO = Number(process.env.QW_CACHE_BILL_RATIO || 0.1)

/** 一次调用折算成「计费 token」= 未命中输入 + 命中×系数 + 输出 */
function billableWeight(promptTokens, cachedTokens, completionTokens) {
  const p = Math.max(0, Number(promptTokens) || 0)
  const c = Math.min(Math.max(0, Number(cachedTokens) || 0), p)
  const out = Math.max(0, Number(completionTokens) || 0)
  return (p - c) + c * CACHE_BILL_RATIO + out
}

function estimateCredits(upstream, promptTokens, completionTokens, cachedTokens, realm) {
  const factor = factorOf(upstream, realm)
  if (typeof factor !== 'number') return null
  const billable = billableWeight(promptTokens, cachedTokens, completionTokens)
  if (!billable) return null
  return Number(((billable * factor) / divisorOf(realm)).toFixed(6))
}

/**
 * 积分换算系数校准
 *
 * 上游只给 token 不给积分，原先的 divisor=5000 是拍的，实测偏高 10 倍以上。
 * 现在每号记本周期「加权 token」= Σ tokens × 模型因子（保留模型间相对比例），
 * 再用该周期余额的真实下降量反推：divisor = Σ加权token / Σ真实消耗。
 * 系数持久化到 calib.json，重启不丢。
 */
function calibrateCreditDivisor() {
  // 按域分别校准：两域定价体系不同，混在一起算等于两边都错
  let changed = false
  for (const realm of REALM_KEYS) {
    let w = 0
    let used = 0
    let n = 0
    for (const a of pool.accounts) {
      if (realmOf(a) !== realm) continue
      const wt = Number(a.accWeighted) || 0
      if (wt <= 0) continue
      // 优先用同窗口累加的真实消耗（跨充值也成立），没有才退回基线差
      let u = Number(a.accUsed) || 0
      if (u <= 0) {
        if (typeof a.quotaBaseline !== 'number' || typeof a.quotaRemaining !== 'number') continue
        u = a.quotaBaseline - a.quotaRemaining
      }
      if (u <= 0) continue
      w += wt
      used += u
      n += 1
    }
    if (n < 1 || w <= 0 || used <= 0) continue
    const div = Math.round(w / used)
    if (!(div >= 200 && div <= 5e6)) continue
    const prev = CREDIT_CALIB[realm] || {}
    _applyCalib(realm, div, n, w, used, prev)
    changed = true
  }
  return changed ? CREDIT_CALIB : null
}

/** 把一次测量写进该域的系数（EMA 平滑 + 小样本不动） */
function _applyCalib(realm, div, n, w, used, prev) {
  const measured = { divisor: div, samples: n, weighted: Math.round(w), used: Number(used.toFixed(4)), at: Date.now() }
  // 门槛从 200 降到 5：新号一轮对话才几个积分，200 的门槛永远触发不了校准
  if (used < 5) {
    // 样本不足 → 只记录观测值，不改实际使用的系数
    CREDIT_CALIB[realm] = { ...prev, observed: measured }
    return CREDIT_CALIB[realm]
  }
  // EMA 平滑：旧值权重 0.6，新测量 0.4，避免单日波动直接改口径
  const oldDiv = Number(prev.divisor) || 0
  const smooth = oldDiv > 0 ? Math.round(oldDiv * 0.6 + div * 0.4) : div
  CREDIT_DIVISORS[realm] = smooth
  CREDIT_CALIB[realm] = {
    divisor: smooth, samples: n,
    weighted: Math.round(w), used: Number(used.toFixed(4)),
    measured: div, prev: oldDiv || null, at: Date.now(),
  }
  try { writeJson(F.calib, CREDIT_CALIB) } catch {}
  log('info', '积分换算系数已校准', CREDIT_CALIB)
  return CREDIT_CALIB
}

const MODELS_LOWER = new Map(Object.keys(MODELS).map((k) => [k.toLowerCase(), k]))

// 思考型模型：思考链会吃掉 token，max_tokens 太小会正文为空
const THINKING_MODELS = new Set([
  'qwen3.8-flash', 'qwen3.8-max', 'qwen4-max', 'deepseek-v4.1-flash',
  'glm-5.3', 'glm-5.3-flash', 'kimi-k3.1-pro', 'minimax-m3.1-flash', 'gpt-6.1-sol',
])
const MIN_MAX_TOKENS = Number(process.env.QW_MIN_MAX_TOKENS || 512)

function ensureMaxTokens(payload, spec) {
  const want = Number(payload.max_tokens ?? payload.max_completion_tokens ?? 0)
  if (THINKING_MODELS.has(spec.up) && (!want || want < MIN_MAX_TOKENS)) {
    return { ...payload, max_tokens: MIN_MAX_TOKENS }
  }
  if (!want && !payload.max_tokens) return { ...payload, max_tokens: 4096 }
  return payload
}

// ── 日志 ──────────────────────────────────────────────────
const ring = []
function log(level, msg, meta) {
  const rec = { t: new Date().toISOString(), level, msg: String(msg), ...(meta ? { meta } : {}) }
  ring.push(rec)
  if (ring.length > 800) ring.shift()
  const line = rec.t + ' [' + level.toUpperCase() + '] ' + rec.msg + (meta ? ' ' + JSON.stringify(meta) : '')
  try { fs.appendFileSync(F.log, line + '\n') } catch {}
}

// ── 工具 ──────────────────────────────────────────────────

/** 消息骨架：判断前缀在哪一层分叉（不落原文） */
function messageSkeleton(messages) {
  const arr = Array.isArray(messages) ? messages : []
  const roles = arr.map((m) => String((m && m.role) || '?').charAt(0)).join('')
  const lens = arr.map((m) => {
    const c = m && m.content
    return typeof c === 'string' ? c.length : JSON.stringify(c || '').length
  })
  const txt = (i) => {
    const m = arr[i]
    if (!m) return ''
    return typeof m.content === 'string' ? m.content : JSON.stringify(m.content || '')
  }
  const h = (i) => (arr[i] ? createHash('sha256').update(txt(i)).digest('hex').slice(0, 8) : '-')
  // 前 6 条的摘要：用于定位哪一层开始漂移
  const head = []
  for (let i = 0; i < Math.min(6, arr.length); i++) {
    const s = txt(i)
    head.push({
      i,
      r: String(arr[i].role || '?').charAt(0),
      len: s.length,
      h: h(i),
    })
  }
  return {
    n: arr.length,
    roles: roles.slice(0, 30),
    firstLen: lens[0] || 0,
    totalChars: lens.reduce((a, b) => a + b, 0),
    h0: h(0), h1: h(1), h2: h(2),
    hLast: h(arr.length - 1), hPrev: h(arr.length - 2),
    lenLast: lens[arr.length - 1] || 0,
    head,
  }
}

function readJson(file, fallback) {
  try { const j = JSON.parse(fs.readFileSync(file, 'utf8')); return j ?? fallback } catch { return fallback }
}
function writeJson(file, obj) {
  try { const tmp = file + '.tmp'; fs.writeFileSync(tmp, JSON.stringify(obj, null, 2)); fs.renameSync(tmp, file) } catch (e) { log('warn', '写文件失败', { file, err: e.message }) }
}
function jwtExp(tok) {
  try { const p = JSON.parse(Buffer.from(String(tok).split('.')[1], 'base64url').toString('utf8')); return p.exp ? p.exp * 1000 : 0 } catch { return 0 }
}
// ── 设备指纹池：全部取自官方真实值（版本 2.0.0 / release 2.0.0-26111901）
//   差异只放在真实存在的维度：platform(win32|darwin) × arch(x64|arm64) × 语言(3 种)
//   每个账号按 uid/email 稳定落到同一组合，不会随请求漂移。
const FP_VER = CLIENT_VER          // 官方现值 2.0.0，不编造
const FP_REL = CLIENT_REL          // 官方现值 2.0.0-26111901，不编造
const FP_BUILD = CLIENT_REL.split('-').pop()
const FP_PLATS = [
  { plat: 'win32',  arch: 'x64',   lang: 'zh-CN,zh;q=0.9,en;q=0.8' },
  { plat: 'win32',  arch: 'x64',   lang: 'zh-CN,zh;q=0.9' },
  { plat: 'win32',  arch: 'arm64', lang: 'zh-CN,zh;q=0.9,en;q=0.8' },
  { plat: 'darwin', arch: 'arm64', lang: 'zh-CN,zh;q=0.9,en;q=0.8' },
  { plat: 'darwin', arch: 'x64',   lang: 'zh-CN,zh;q=0.9' },
  { plat: 'darwin', arch: 'arm64', lang: 'zh-CN,zh;q=0.9' },
  { plat: 'win32',  arch: 'x64',   lang: 'en-US,en;q=0.9,zh-CN;q=0.8' },
  { plat: 'win32',  arch: 'arm64', lang: 'zh-CN,zh-TW;q=0.9,zh;q=0.8' },
  { plat: 'darwin', arch: 'arm64', lang: 'en-US,en;q=0.9,zh-CN;q=0.8' },
  { plat: 'darwin', arch: 'x64',   lang: 'zh-CN,zh;q=0.9,en;q=0.8' },
  { plat: 'win32',  arch: 'x64',   lang: 'zh-CN' },
  { plat: 'darwin', arch: 'arm64', lang: 'zh-CN,zh;q=0.9,en-US;q=0.7' },
]
// 国内版独立指纹池：平台/语言分布与国际版不同，且用不同排列，
// 同一 uid 在两域计算出的索引互不相关（哈希里掺了 realm 前缀）。
const FP_PLATS_CN = [
  { plat: 'win32',  arch: 'x64',   lang: 'zh-CN,zh-Hans;q=0.9,en;q=0.6' },
  { plat: 'win32',  arch: 'x64',   lang: 'zh-CN,zh-Hans;q=0.9' },
  { plat: 'win32',  arch: 'arm64', lang: 'zh-CN,zh;q=0.8,en;q=0.5' },
  { plat: 'win32',  arch: 'x64',   lang: 'zh-CN,zh-Hant;q=0.8' },
  { plat: 'darwin', arch: 'arm64', lang: 'zh-CN,zh-Hans;q=0.95' },
  { plat: 'win32',  arch: 'x64',   lang: 'zh-CN,zh;q=0.85' },
  { plat: 'darwin', arch: 'x64',   lang: 'zh-CN,zh-Hans;q=0.9' },
  { plat: 'win32',  arch: 'arm64', lang: 'zh-CN,zh-Hans;q=0.9' },
  { plat: 'win32',  arch: 'x64',   lang: 'zh-CN,zh-Hans;q=0.9,en;q=0.7' },
  { plat: 'darwin', arch: 'arm64', lang: 'zh-CN,zh-Hant;q=0.9' },
  { plat: 'win32',  arch: 'arm64', lang: 'zh-CN,zh;q=0.75' },
  { plat: 'darwin', arch: 'x64',   lang: 'zh-CN,zh-Hans;q=0.85' },
]
const FP_POOLS = {
  intl: FP_PLATS,
  cn: FP_PLATS_CN,
}
function fpPool(a) { return FP_POOLS[realmOf(a)] || FP_POOLS.intl }
function fpIdx(a) {
  // 哈希掺入 realm：同一 uid 在国际版/国内版落到互不相关的指纹
  const raw = String(typeof a === 'string' ? a : ((a && (a.uid || a.email)) || ''))
  const s = realmOf(a) + '|' + raw
  let h = 2166136261
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619) }
  return (h >>> 0) % fpPool(a).length
}
function clientHeaders(extra = {}, a = null) {
  const p = fpPool(a)[fpIdx(a)]
  // 版本号按域取：国际版 2.1.0 / 国内版 2.3.4，与各自真实客户端一致
  const rc = a && REALMS[realmOf(a)] ? REALMS[realmOf(a)] : null
  const vVer = (rc && rc.clientVer) || FP_VER
  const vRel = (rc && rc.clientRel) || FP_REL
  const h = {
    Accept: 'application/json',
    'Accept-Language': p.lang,
    'User-Agent': 'qoderwork/' + vVer,
    'X-QwenWork-Version': vVer,
    'X-QwenWork-Release-Version': vRel,
    'X-QwenWork-Build': vRel.split('-').pop(),
    'X-QwenWork-Platform': p.plat,
    'X-QwenWork-Arch': p.arch,
    'X-QwenWork-Channel': 'stable',
    'X-QwenWork-App-Mode': 'standard',
    // 官方每次请求都带 X-Request-Id（随机 UUID）
    'X-Request-Id': randomUUID(),
  }
  return { ...h, ...extra }
}

// ── 账号池 ────────────────────────────────────────────────
let pool = readJson(F.accounts, { accounts: [] })
if (!Array.isArray(pool.accounts)) pool.accounts = []
const savePool = () => writeJson(F.accounts, pool)

// 额度标记后多久允许试探：上游的 429 有时是临时限流而非真耗尽，
// 永久封锁会让账号白白饿死，所以过了探测窗口就放行试一次。
const QUOTA_PROBE_MS = Number(process.env.QW_QUOTA_PROBE_MS || 10 * 60 * 1000)
// 额度每天凌晨刷新：余额低于该阈值的号当天不再参与选号，硬等刷新点
const QUOTA_MIN = Number(process.env.QW_QUOTA_MIN || 10)
const QUOTA_RESET_HOUR = Number(process.env.QW_QUOTA_RESET_HOUR || 0)
const QUOTA_TZ_OFFSET = Number(process.env.QW_TZ_OFFSET || 8)

/** 最近一次额度刷新时刻（默认北京时间每天 0 点） */
function lastQuotaReset(now) {
  const t = (now || Date.now()) + QUOTA_TZ_OFFSET * 3600000
  const dayStart = Math.floor(t / 86400000) * 86400000 + QUOTA_RESET_HOUR * 3600000
  let reset = dayStart - QUOTA_TZ_OFFSET * 3600000
  if (reset > (now || Date.now())) reset -= 86400000
  return reset
}

/** 严格判定（面板显示用）：确实不能发请求 */
// ── 冻结判定 ────────────────────────────────────────────────
// 上游 freeze_credit 是「请求进行中临时预留的积分」，跑完自动归零，
// 不是处罚。之前只要 >0 就标 frozen，把正在干活的健康号全挂了红牌。
// 现在区分：
//   busy   = 余额充足 + 预留时间短（正常在跑，照常派活）
//   frozen = 余额见底还冻结，或预留超 30 分钟仍未释放（真异常）
const FREEZE_STALE_MS = Number(process.env.QW_FREEZE_STALE_MS || 30 * 60 * 1000)
function freezeState(a) {
  const f = Number(a && a.freezeCredit) || 0
  if (f <= 0) return null
  const rem = (typeof a.quotaRemaining === 'number') ? a.quotaRemaining : null
  // 订阅号余额不受阈值限制，只要有余额就算在用
  const floor = (a && a.bypassBalance === true) ? 0 : QUOTA_MIN
  if (rem != null && rem > floor) {
    const age = Date.now() - Number(a.freezeAt || 0)
    return age < FREEZE_STALE_MS ? 'busy' : 'frozen'
  }
  return 'frozen'
}

function hasQuota(a) {
  if (!a) return false
  if (a.archived) return false
  const q0 = a.quotaRemaining
  // 余额 0：上游必定 402 INSUFFICIENT_RESOURCES，任何情况都别选
  if (a.quotaExceeded === true || (typeof q0 === 'number' && q0 <= 0)) return false
  // 订阅用户：上游 bypass_balance_check=true，余额低也能建会话。
  // 之前按 QUOTA_MIN=10 硬判，把 4 个订阅号全误杀成「额度不足」。
  if (a.bypassBalance === true) return true
  const now = Date.now()
  const q = a.quotaRemaining
  const low = a.quotaExceeded === true
    || (typeof q === 'number' && q < QUOTA_MIN)
  if (!low) return true
  // 额度是每天凌晨刷新的：刷新点之前这个号一律不再调用，
  // 刷新点之后才放行（标记时间早于最近一次刷新点 = 新的一天，允许再试）。
  const mark = a.quotaExceededAt || a.quotaAt || 0
  return mark < lastQuotaReset(now)
}

/** 选择器判定（含试探）：耗尽标记过了窗口就允许再试 */
function quotaSelectable(a, now) {
  if (!a) return false
  return hasQuota(a)
}

// 忙闲感知：记录每个账号最近一次请求时间。
// 上游对单账号有并发限制，同一号短时间挤太多请求会排队到几十秒，
// 所以 2.5 秒内有过请求的号视为「忙」，新请求优先绕开。
const acctLastAt = new Map()
const ACCT_BUSY_WINDOW = 2500
function acctBusy(id) { return Date.now() - (acctLastAt.get(id) || 0) < ACCT_BUSY_WINDOW }
function acctTouch(id) { acctLastAt.set(id, Date.now()) }

function pickAccount(exclude = new Set(), realm = null) {
  const now = Date.now()
  const base = pool.accounts.filter((a) =>
    a.archived !== true && a.enabled !== false && a.access &&
    (a.cooldownUntil || 0) < now && !exclude.has(a.id) &&
    // realm 指定时只在同域账号里挑，避免国际版请求落到国内号上
    (!realm || realmOf(a) === realm))
  const good = base.filter(hasQuota)
  let list = good
  if (!list.length) {
    // 低额度号当天不再硬塞：宁可报不可用，也不要拿没额度的号去打上游
    log('warn', '全池低额度，等额度凌晨刷新', { n: base.length })
    return null
  }
  if (!list.length) return null
  return list.sort((a, b) => {
    const fa = a.failCount || 0, fb = b.failCount || 0
    if (fa !== fb) return fa - fb
    const now2 = Date.now()
    const pa = (a.quotaExceeded === true && now2 - (a.quotaExceededAt || 0) <= QUOTA_PROBE_MS) ? 1 : 0
    const pb = (b.quotaExceeded === true && now2 - (b.quotaExceededAt || 0) <= QUOTA_PROBE_MS) ? 1 : 0
    if (pa !== pb) return pa - pb
    // 忙闲优先：空闲号排在忙号前面，避免单号被上游限流拖成几十秒。
    const ba = acctBusy(a.id) ? 1 : 0
    const bb = acctBusy(b.id) ? 1 : 0
    if (ba !== bb) return ba - bb
    // 同为忙或同为闲：优先最久没用过的（低频时自然分散有限，缓存仍可用）
    const la = acctLastAt.get(a.id) || 0
    const lb = acctLastAt.get(b.id) || 0
    if (la !== lb) return la - lb
    return String(a.id).localeCompare(String(b.id))
  })[0]
}
function markFail(a, hard, reason) {
  a.failCount = (a.failCount || 0) + 1
  a.lastFailAt = Date.now()
  a.lastFailReason = reason || (hard ? 'hard' : 'soft')
  a.cooldownUntil = Date.now() + (hard ? 60000 : 15000) * Math.min(a.failCount, 6)
  savePool()
}
function markOk(a) {
  if (a.failCount) { a.failCount = 0; savePool() }
  a.lastOkAt = Date.now()
  // 成功即证明额度可用，清掉耗尽标记
  if (a.quotaExceeded === true) { a.quotaExceeded = false; delete a.quotaExceededAt; savePool() }
}

async function refreshAccount(a) {
  if (!a.refresh) throw new Error('缺 refresh')
  const r = await fetch(realmCfg(a).authBase + '/api/v1/deviceToken/refresh', {
    method: 'POST',
    headers: clientHeaders({ Authorization: 'Bearer ' + a.access, 'Content-Type': 'application/json' }, a),
    body: JSON.stringify({ refresh_token: a.refresh, target: 'c' }),
  })
  const txt = await r.text()
  if (!r.ok) throw new Error('refresh ' + r.status + ' ' + txt.slice(0, 140))
  const j = JSON.parse(txt)
  const access = j.device_token ?? j.token ?? j.access_token
  if (!access) throw new Error('refresh 无 token')
  a.access = access
  if (j.refresh_token) a.refresh = j.refresh_token
  a.accessExpires = jwtExp(access) || a.accessExpires
  a.lastRefreshedAt = Date.now()
  savePool()
  return a
}

async function fetchQuota(a) {
  const _lang = (fpPool(a)[fpIdx(a)].lang || '').startsWith('zh') ? 'zh-CN' : 'en-US'
  const r = await fetch(realmCfg(a).authBase + '/api/v1/adapter/user/account-context?include=user,plan,quota,page,data_sharing', {
    headers: clientHeaders({
      Authorization: 'Bearer ' + a.access,
      'X-QwenWork-Language': _lang,
    }, a),
  })
  if (!r.ok) throw new Error('额度 ' + r.status)
  const d = (await r.json()).data || {}
  // 冻结额度只在 /user/balance 里有，单独查一次
  let freezeCredit = null
  try {
    const rb = await fetch(realmCfg(a).apiBase + '/user/balance', {
      headers: clientHeaders({ Authorization: 'Bearer ' + a.access }, a),
    })
    if (rb.ok) {
      const jb = await rb.json()
      const db = jb?.data || {}
      if (typeof db.freeze_credit === 'number') freezeCredit = db.freeze_credit
      // 订阅用户上游放行余额检查（bypass_balance_check=true），
      // 余额再低也能建会话 —— 不能按固定阈值判死
      const adm = db.admission || {}
      a.bypassBalance = adm.bypass_balance_check === true
      a.checkedBypassAt = Date.now()
    }
  } catch {}
  // 上游免费版（subscription-*-free）的 quota.total / quota.used 恒为 null，
  // 这里用本地基线兜底，否则面板只能显示「未知」。
  // quotaBaseline 是该账号见过的最高余额（首次拉取即 700/400），
  // 剩余由上游实时返回，两者相减就是本周期真实已用。
  const _rem = (typeof d.quota?.remaining === 'number') ? d.quota.remaining : null
  const _base = (typeof a.quotaBaseline === 'number') ? a.quotaBaseline : null
  const _total = (typeof d.quota?.total === 'number') ? d.quota.total
    : (_base != null && _rem != null ? Math.max(_base, _rem) : null)
  const _used = (typeof d.quota?.used === 'number') ? d.quota.used
    : (_base != null && _rem != null ? Number(Math.max(0, _base - _rem).toFixed(4)) : null)
  return {
    quotaRemaining: _rem,
    quotaTotal: _total,
    quotaUsed: _used,
    quotaExceeded: d.quota?.exceeded === true,
    freezeCredit: freezeCredit,
    freezeAt: (freezeCredit || 0) > 0 ? Date.now() : 0,
    planName: d.plan?.name || '',
    planSubscribed: d.plan?.is_subscribed === true,
    planSessions: d.plan?.sessions ?? null,
    planStorage: d.plan?.storage ?? null,
    quotaAt: Date.now(),
  }
}
/**
 * 额度刷新 + 账号自愈
 *
 * 旧版对 enabled:false 的账号直接 continue——既不选它、也不查它额度，
 * 于是额度恢复了也永远发现不了，账号永久饿死（线上两个号就是这样废掉的）。
 * 现在：禁用账号也照查，额度回来后自动解禁（手动禁用的不动）。
 */
async function refreshAllQuotas() {
  for (const a of pool.accounts) {
    if (!a.access) continue
    let q = null
    try {
      q = await fetchQuota(a)
    } catch (e) {
      const msg = String(e.message || '')
      // token 过期 → 续期后立刻重查一次
      if (/\b401\b|\b403\b/.test(msg) && a.refresh) {
        try {
          await refreshAccount(a)
          q = await fetchQuota(a)
        } catch (e2) {
          log('warn', '续期后额度仍失败', { account: a.email || a.id, err: String(e2.message).slice(0, 60) })
        }
      } else {
        log('warn', '额度查询失败', { account: a.email || a.id, err: msg.slice(0, 60) })
      }
    }
    if (!q) continue

    // 上游只给 remaining，不给 used/total，所以用「本周期余额峰值」当初始额度：
    // 真实消耗 = 峰值 - 当前剩余。跨过凌晨刷新点（额度重置）后基线跟着重置。
    const _reset = lastQuotaReset()
    // ── 真实消耗累计（只增不减）────────────────────────────
    // 按「上次剩余 - 本次剩余」的下降量累加。充值/赠送让余额上升时
    // delta<0，不计消耗也不清零历史 —— 否则领 500 积分后「已用」瞬间归零。
    const _prev = (typeof a.quotaLast === 'number') ? a.quotaLast : null
    const _cur = (typeof q.quotaRemaining === 'number') ? q.quotaRemaining : null
    if (_prev != null && _cur != null) {
      const _d = _prev - _cur
      if (_d > 0) {
        a.quotaUsedTotal = Number((Number(a.quotaUsedTotal || 0) + _d).toFixed(4))
        a.accUsed = Number((Number(a.accUsed || 0) + _d).toFixed(4))
      }
    }
    if (_cur != null) a.quotaLast = _cur

    if (!a.baselineAt || a.baselineAt < _reset) {
      a.quotaBaseline = (typeof q.quotaRemaining === 'number') ? q.quotaRemaining : null
      a.baselineAt = Date.now()
      // 跨天：本周期校准样本归零；终身累计 quotaUsedTotal 保留
      a.accWeighted = 0
      a.accUsed = 0
    } else if (typeof q.quotaRemaining === 'number'
               && q.quotaRemaining > (typeof a.quotaBaseline === 'number' ? a.quotaBaseline : -Infinity)) {
      // 充值/赠送：基线抬到新高位用于算本周期额度，
      // 但 accWeighted / accUsed / quotaUsedTotal 一律不清零
      a.quotaBaseline = q.quotaRemaining
    }

    const before = a.quotaExceeded === true
    Object.assign(a, q)
    if (q.quotaExceeded) {
      a.quotaExceededAt = a.quotaExceededAt || Date.now()
    } else {
      delete a.quotaExceededAt
    }

    // 额度恢复 → 自动解禁（disabledBy==='manual' 的不动，手动关闭的保持关闭）
    const recovered = !q.quotaExceeded && (q.quotaRemaining == null || q.quotaRemaining > 0)
    if (recovered && a.enabled === false && a.disabledBy !== 'manual') {
      a.enabled = true
      a.failCount = 0
      a.cooldownUntil = 0
      delete a.disabledBy
      log('info', '额度恢复，账号自动解禁', { account: a.email || a.id, remaining: q.quotaRemaining })
    }
    // 冷却已过但还留着 failCount → 归零，别让它永久劣后
    if ((a.cooldownUntil || 0) < Date.now() && (a.failCount || 0) > 0 && recovered) {
      a.failCount = 0
      a.cooldownUntil = 0
    }
    if (before !== (a.quotaExceeded === true)) {
      log('info', '额度状态变化', { account: a.email || a.id, exceeded: a.quotaExceeded === true, remaining: a.quotaRemaining })
    }
  }
  calibrateCreditDivisor()
  savePool()
}

// 定时维护
setInterval(() => {
  for (const a of pool.accounts) {
    const left = (a.accessExpires || jwtExp(a.access)) - Date.now()
    if (left > 0 && left < 24 * 3600 * 1000) {
      refreshAccount(a).then(() => log('info', '账号续期成功', { account: a.email || a.id })).catch((e) => log('warn', '续期失败', { err: e.message }))
    }
  }
}, 30 * 60 * 1000).unref()
setInterval(() => { refreshAllQuotas().catch(() => {}) }, 10 * 60 * 1000).unref()

// ── 会话 + maas 密钥池 ───────────────────────────────────
const SESSION_TTL_MS = Number(process.env.QW_SESSION_TTL_MS || 110 * 60 * 1000)
const sessions = new Map()   // sessionId -> {account, token, baseUrl, expiresAt, mode, lastUsed}
const convMap = new Map()    // convKey -> sessionId

/**
 * 会话亲和性落盘
 * 缓存按「账号 + 前缀」计，重启后若把老对话洗到新账号，前缀白攒。
 * 这里在停机重启时把会话和对话映射一起恢复，尽量不洗牌。
 */
function restoreSessions() {
  try {
    const d = readJson(F.sessions, null)
    if (!d) return
    const now = Date.now()
    let ses = 0
    let conv = 0
    for (const [sid, rec] of (d.sessions || [])) {
      if (!rec || !(rec.expiresAt - now > 5 * 60 * 1000)) continue
      sessions.set(sid, rec)
      ses++
    }
    for (const [k, sid] of (d.convMap || [])) {
      if (sessions.has(sid)) { convMap.set(k, sid); conv++ }
    }
    if (ses) log('info', '会话亲和性已恢复', { sessions: ses, conv: conv })
  } catch (e) {
    log('warn', '会话恢复失败', { err: String(e && e.message || e).slice(0, 80) })
  }
}
restoreSessions()

let sessionsDirty = false
function saveSessions() {
  try {
    if (!sessionsDirty) return
    sessionsDirty = false
    const now = Date.now()
    const s = []
    for (const [sid, rec] of sessions) {
      if (rec.expiresAt - now > 5 * 60 * 1000) s.push([sid, rec])
    }
    const c = []
    for (const [k, sid] of convMap) if (sessions.has(sid)) c.push([k, sid])
    writeJson(F.sessions, { at: now, sessions: s, convMap: c })
    try { fs.chmodSync(F.sessions, 0o600) } catch (_e) {}
  } catch (_e) {}
}
setInterval(saveSessions, 8000).unref()

let createChain = Promise.resolve()
const serial = (fn) => { const r = createChain.then(fn, fn); createChain = r.catch(() => {}); return r }

async function createSession(mode, token, account) {
  return serial(async () => {
    for (let i = 0; i < 8; i++) {
      const r = await fetch(realmCfg(account).apiBase + '/api/chat-sessions', {
        method: 'POST',
        headers: clientHeaders({ Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' }, account),
        body: JSON.stringify({ agent_id: AGENT_ID, mode, channel: CHANNEL }),
      })
      const txt = await r.text()
      if (r.status === 409) { await new Promise((s) => setTimeout(s, 1500 + i * 600)); continue }
      if (r.status === 422) { const e = new Error('档位不可用 ' + mode); e.code = 'MODE'; throw e }
      if (r.status === 402) { const e = new Error('账号额度不足'); e.code = 'QUOTA'; throw e }
      if (r.status === 401) { const e = new Error('账号令牌失效'); e.code = 'AUTH'; throw e }
      if (!r.ok) throw new Error('建会话 ' + r.status + ' ' + txt.slice(0, 120))
      const j = JSON.parse(txt)
      if (!j.id) throw new Error('建会话无 id')
      return j
    }
    throw new Error('建会话持续冲突')
  })
}

async function mintMaas(sessionId, token, account) {
  const r = await fetch(realmCfg(account).apiBase + '/api/desktop-sessions', {
    method: 'POST',
    headers: clientHeaders({ Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' }, account),
    body: JSON.stringify({ session_id: sessionId }),
  })
  const txt = await r.text()
  if (!r.ok) { const e = new Error('签密钥 ' + r.status); e.status = r.status; throw e }
  const j = JSON.parse(txt)
  const t = j.access_token || j.accessKey
  if (!t) throw new Error('签密钥无 access_token')
  const ttl = typeof j.ttl_ms === 'number' && j.ttl_ms > 0 ? j.ttl_ms : 7200000
  let base = (j.base_url || realmCfg(account).maasBase).replace(/\/+$/, '')
  if (!base.endsWith('/v1')) base += '/v1'
  return { token: t, baseUrl: base, expiresAt: typeof j.expires_at_ms === 'number' && j.expires_at_ms > 0 ? j.expires_at_ms : Date.now() + ttl }
}

const sessionPending = new Map()
async function acquireSession(mode, account, convKey) {
  const key = JSON.stringify([mode, account.id, convKey])
  if (sessionPending.has(key)) {
    await sessionPending.get(key)
    return acquireSessionInner(mode, account, convKey)
  }
  const p = acquireSessionInner(mode, account, convKey)
  sessionPending.set(key, p)
  try { return await p } finally { if (sessionPending.get(key) === p) sessionPending.delete(key) }
}
// 每账号只保留 N 个会话（默认 1）。上游把每个会话当「一个任务」，
// 短时间堆很多空任务会被判定滥用 → 冻结积分 → 结算清零。必须压到最低。
let SESS_PER_ACC = Number(process.env.QW_SESS_PER_ACC || 1)
let SESS_IDLE_MS = Number(process.env.QW_SESS_IDLE_MS || 60000)

function dropSession(sid, why) {
  if (!sid) return
  sessions.delete(sid)
  for (const [k, v] of convMap) if (v === sid) convMap.delete(k)
  sessionsDirty = true
  if (why) log('info', '丢弃会话', { session: String(sid).slice(0, 8), why })
}

function evictAccountSessions(accountId, need, excludeSid) {
  const mine = []
  for (const [sid, s] of sessions) {
    if (s.account === accountId && sid !== excludeSid) mine.push([sid, s])
  }
  const over = mine.length + need - SESS_PER_ACC
  if (over <= 0) return 0
  mine.sort((a, b) => a[1].lastUsed - b[1].lastUsed)
  const now = Date.now()
  let n = 0
  for (const [sid, s] of mine) {
    if (n >= over) break
    if (now - s.lastUsed < SESS_IDLE_MS) continue
    dropSession(sid, 'limit')
    n++
  }
  return n
}

async function acquireSessionInner(mode, account, convKey) {
  const now = Date.now()
  // ① 该账号已有可用会话 → 一律复用，不按 convKey 分裂出新的
  let best = null
  for (const [sid, s] of sessions) {
    if (s.account !== account.id) continue
    if (s.mode !== mode) continue
    if (s.expiresAt - now < 5 * 60 * 1000) continue
    if (!best || s.lastUsed > best[1].lastUsed) best = [sid, s]
  }
  if (best) {
    best[1].lastUsed = now
    if (convKey) convMap.set(convKey, best[0])
    sessionsDirty = true
    return { sessionId: best[0], ...best[1], reused: true }
  }

  // ② 没有可用会话：先清旧，再建一个
  evictAccountSessions(account.id, 1)
  const sess = await createSession(mode, account.access, account)
  let mint
  try {
    mint = await mintMaas(sess.id, account.access, account)
  } catch (e) {
    dropSession(sess.id, 'mint-fail')
    throw e
  }
  const rec = { account: account.id, mode, ...mint, createdAt: now, lastUsed: now }
  sessions.set(sess.id, rec)
  if (convKey) convMap.set(convKey, sess.id)
  sessionsDirty = true
  log('info', '新会话', { session: sess.id.slice(0, 8), mode, perAcc: SESS_PER_ACC })
  return { sessionId: sess.id, ...rec, reused: false }
}

// 过期清理
setInterval(() => {
  const now = Date.now()
  for (const [sid, s] of sessions) {
    if (s.expiresAt - now < 5 * 60 * 1000) {
      sessions.delete(sid)
      for (const [k, v] of convMap) if (v === sid) convMap.delete(k)
    }
  }
  if (sessions.size > 300) {
    const old = [...sessions.entries()].sort((a, b) => a[1].lastUsed - b[1].lastUsed)
    for (const [sid] of old.slice(0, sessions.size - 300)) {
      sessions.delete(sid)
      for (const [k, v] of convMap) if (v === sid) convMap.delete(k)
    }
  }
  sessionsDirty = true
}, 5 * 60 * 1000).unref()

// Cache policy: preserve current messages and roles exactly; observe hashes only.

// ── 缓存账本 ──────────────────────────────────────────────
let cacheBook = readJson(F.cache, { prefixes: {}, total: { requests: 0, prompt: 0, cached: 0 } })
if (!cacheBook.prefixes) cacheBook.prefixes = {}
if (!cacheBook.total) cacheBook.total = { requests: 0, prompt: 0, cached: 0 }
cacheBook.measurementVersion = 2
if (!cacheBook.verified) cacheBook.verified = { requests: 0, prompt: 0, cached: 0, unknown: 0, invalid: 0 }
let cacheDirty = false

function recountCache(fp, prompt, cached, usage) {
  const measured = usage?.cache_usage_known === true && usage?.cache_usage_valid === true
  if (!measured) {
    cacheBook.verified[usage?.cache_usage_valid === false ? 'invalid' : 'unknown']++
    cacheDirty = true
    return
  }
  cacheBook.verified.requests++; cacheBook.verified.prompt += prompt; cacheBook.verified.cached += cached
  const rec = cacheBook.prefixes[fp] || { hits: 0, misses: 0, prompt: 0, cached: 0, firstSeen: Date.now(), lastSeen: 0 }
  rec.prompt += prompt || 0
  rec.cached += cached || 0
  if ((cached || 0) > 0) rec.hits++
  else rec.misses++
  rec.lastSeen = Date.now()
  cacheBook.prefixes[fp] = rec
  cacheBook.total.requests++
  cacheBook.total.prompt += prompt || 0
  cacheBook.total.cached += cached || 0
  const keys = Object.keys(cacheBook.prefixes)
  if (keys.length > 2000) {
    keys.sort((a, b) => (cacheBook.prefixes[a].lastSeen || 0) - (cacheBook.prefixes[b].lastSeen || 0))
    for (const k of keys.slice(0, keys.length - 2000)) delete cacheBook.prefixes[k]
  }
  cacheDirty = true
}
setInterval(() => { if (cacheDirty) { writeJson(F.cache, cacheBook); cacheDirty = false } }, 5000).unref()


// ── 最近请求明细（环形缓冲 200 条）─────────────────────────
const RECENT_MAX = 200
const recentRequests = []
function generationTps(tokens, ms, ttftMs) {
  if (!Number.isFinite(ttftMs) || ttftMs < 0 || tokens < 10) return null
  const duration = ms - ttftMs
  return duration >= 120 ? Number((tokens * 1000 / duration).toFixed(1)) : null
}
// 重启后从 usage.jsonl 回放最近明细：否则面板的消耗记录一重启就空
;(function restoreRecent() {
  try {
    if (!fs.existsSync(F.usage)) return
    const lines = fs.readFileSync(F.usage, 'utf8').trim().split('\n').filter(Boolean).slice(-RECENT_MAX)
    for (const ln of lines) {
      let r
      try { r = JSON.parse(ln) } catch { continue }
      const u = r.usage || {}
      const ct = u.completion_tokens || 0
      const pt = u.prompt_tokens || 0
      recentRequests.push({
        t: r.t || '', model: r.model || '', upstream: r.upstream || '',
        cache: r.cache || null,
        usageKnown: u.cache_usage_known ?? null,
        account: r.account || '',
        prompt: pt, completion: ct,
        cached: (u.prompt_tokens_details && u.prompt_tokens_details.cached_tokens) || null,
        hitRate: u.cache_hit_rate ?? null,
        reasoning: (u.completion_tokens_details && u.completion_tokens_details.reasoning_tokens) || 0,
        credits: r.ok ? estimateCredits(r.upstream || '', pt, ct,
              (u.prompt_tokens_details && u.prompt_tokens_details.cached_tokens) || 0,
              (() => { const _a = pool.accounts.find((x) => x.email === r.account || x.id === r.account); return _a ? realmOf(_a) : 'intl' })()) : 0,
        totalTokens: pt + ct,
        ms: r.ms || 0,
        ttftMs: r.ttftMs == null ? null : r.ttftMs,
        ttftBasis: r.ttftBasis ?? null,
        ttfbMs: r.ttfbMs == null ? null : r.ttfbMs,
        tps: r.ttftBasis === 'request' ? generationTps(ct, r.ms, r.ttftMs) : null,
        stream: r.stream !== false,
        ok: !!r.ok,
        err: r.err || null,
        restored: true,
      })
    }
    if (recentRequests.length) log('info', '消耗明细已回放', { n: recentRequests.length })
  } catch (e) { try { log('warn', '消耗明细回放失败', { err: String(e.message).slice(0, 60) }) } catch {} }
})()
function pushRecent(rec) {
  recentRequests.push(rec)
  if (recentRequests.length > RECENT_MAX) recentRequests.shift()
}

// ── 用量统计 ──────────────────────────────────────────────
let stats = readJson(F.stats, null) || { total: {}, byModel: {}, byAccount: {}, byDay: {}, byHour: {} }
for (const k of ['byModel', 'byAccount', 'byDay', 'byHour']) if (!stats[k] || typeof stats[k] !== 'object') stats[k] = {}
if (!stats.total) stats.total = {}
let statsDirty = false

function recordUsage({ model, account, usage, ms, ok, err, ttftMs, ttfbMs, stream, upstream, cacheDiag, latency }) {
  latency?.usage(usage)
  const u = usage || {}
  // 本周期加权 token 累计 → calibrateCreditDivisor() 用它反推真实换算系数
  try {
    const _f = factorOf(upstream || '', account ? realmOf(account) : 'intl')
    if (ok && account && typeof account === 'object' && typeof _f === 'number') {
      // 与 estimateCredits 同口径（缓存感知），否则校准会把缓存折扣
      // 吸进 divisor，导致缓存多的请求被系统性多算
      const _tk = billableWeight(
        u.prompt_tokens || 0,
        (u.prompt_tokens_details && u.prompt_tokens_details.cached_tokens) || 0,
        u.completion_tokens || 0,
      )
      account.accWeighted = (Number(account.accWeighted) || 0) + _tk * _f
    }
  } catch {}
  const cacheEvent = cacheDiag ? cacheObserver.finish(cacheDiag, usage) : null
  if (cacheEvent) missTrace.finish(cacheDiag, cacheEvent, ok)
  if (cacheEvent) log('info', '缓存实测', cacheEvent)
  // 明细入环
  try {
    pushRecent({
      t: new Date().toISOString(),
      model,
      upstream: upstream || '',
      cache: cacheEvent,
      usageKnown: u.cache_usage_known ?? null,
      account: (account && (account.email || account.id)) || '',
      prompt: u.prompt_tokens || 0,
      completion: u.completion_tokens || 0,
      cached: u.cache_usage_known && u.cache_usage_valid ? u.prompt_tokens_details.cached_tokens : null,
      hitRate: u.cache_hit_rate ?? null,
      reasoning: (u.completion_tokens_details && u.completion_tokens_details.reasoning_tokens) || 0,
      credits: ok ? estimateCredits(upstream || '', u.prompt_tokens || 0, u.completion_tokens || 0,
          (u.prompt_tokens_details && u.prompt_tokens_details.cached_tokens) || 0,
          account ? realmOf(account) : 'intl') : 0,
      totalTokens: (u.prompt_tokens || 0) + (u.completion_tokens || 0),
      ms: ms || 0,
      // -1 表示「一直没正文」（纯思考），前端显示 —
      ttftMs: ttftMs == null ? null : ttftMs,
      ttftBasis: 'request',
      ttfbMs: ttfbMs == null ? null : ttfbMs,
      tps: generationTps(u.completion_tokens || 0, ms, ttftMs),
      stream: !!stream,
      ok: !!ok,
      err: err || null,
    })
  } catch {}
  const day = new Date().toISOString().slice(0, 10)
  const hour = new Date().toISOString().slice(0, 13)
  const bump = (o) => {
    o.requests = (o.requests || 0) + 1
    if (ok) {
      o.prompt = (o.prompt || 0) + (u.prompt_tokens || 0)
      o.completion = (o.completion || 0) + (u.completion_tokens || 0)
      o.cached = (o.cached || 0) + (u.prompt_tokens_details?.cached_tokens || 0)
      const cr = estimateCredits(upstream || '', u.prompt_tokens || 0, u.completion_tokens || 0,
          (u.prompt_tokens_details && u.prompt_tokens_details.cached_tokens) || 0,
          account ? realmOf(account) : 'intl')
      if (cr != null) o.credits = Number(((o.credits || 0) + cr).toFixed(6))
    } else o.errors = (o.errors || 0) + 1
  }
  bump(stats.total)
  stats.byModel[model] = stats.byModel[model] || {}; bump(stats.byModel[model])
  const ak = (account && (account.email || account.id)) || 'unknown'
  stats.byAccount[ak] = stats.byAccount[ak] || {}; bump(stats.byAccount[ak])
  stats.byDay[day] = stats.byDay[day] || {}; bump(stats.byDay[day])
  stats.byHour[hour] = stats.byHour[hour] || {}; bump(stats.byHour[hour])
  statsDirty = true
  try {
    fs.appendFileSync(F.usage, JSON.stringify({
      t: new Date().toISOString(), model, account: ak, ms, ok, usage: u,
      cache: cacheEvent, err: err || null,
      upstream: upstream || '',
      credits: ok ? estimateCredits(upstream || '', u.prompt_tokens || 0, u.completion_tokens || 0,
          (u.prompt_tokens_details && u.prompt_tokens_details.cached_tokens) || 0,
          account ? realmOf(account) : 'intl') : 0,
      ttftMs: ttftMs == null ? null : ttftMs,
      ttftBasis: 'request',
      ttfbMs: ttfbMs == null ? null : ttfbMs,
      stream: !!stream,
    }) + '\n')
  } catch {}
}
setInterval(() => { if (statsDirty) { writeJson(F.stats, stats); statsDirty = false } }, 5000).unref()

// ── 上游调用（含换号重试）────────────────────────────────
// 上游平台自己的故障：换号没用，也不该让账号背锅
const PLATFORM_ERR_RE = /failed_dependency|service[ _-]?unavailable|overloaded|over[ _-]?capacity|internal[ _-]?error|bad[ _-]?gateway|gateway[ _-]?timeout|upstream[ _-]?connect/i
const breaker = { fails: 0, until: 0, lastReason: '' }
function platformDown(txt) {
  return PLATFORM_ERR_RE.test(String(txt || ''))
}
function breakerOpen() {
  return Date.now() < breaker.until
}
function notePlatformFail(reason) {
  breaker.fails += 1
  breaker.lastReason = String(reason || '').slice(0, 80)
  // 连续 3 次平台故障就熔断 20 秒，别把池子撞空
  if (breaker.fails >= 3 && !breakerOpen()) {
    breaker.until = Date.now() + 20000
    log('warn', '上游平台级故障，熔断 20 秒', { fails: breaker.fails, reason: breaker.lastReason })
  }
}
function notePlatformOk() {
  if (breaker.fails) { breaker.fails = 0; breaker.lastReason = '' }
}

function isRetryable(status, text) {
  const s = String(text || '').toLowerCase()
  // 额度 / 限流 / 超时
  if (status === 402 || status === 429 || status === 408) return true
  // 上游 5xx：服务端故障，换号重试比直接甩错误给客户端靠谱
  if (status >= 500 && status <= 599) return true
  // 网络层错误（connect reset / timeout / DNS）
  if (status === 0) return true
  // 文案层信号（有些上游把额度问题包在 200/400 里）
  return /insufficient|balance|quota|rate.?limit|overload|capacity|too.?many|timeout|unavailable/i.test(s)
}

/** 有 refresh 才有续期的可能 */
function a_refreshable(a) {
  return !!(a && a.refresh)
}

/** 上游原始响应落盘开关 */
const RAW_UPSTREAM = process.env.QW_RAW_UPSTREAM === '1'

// QW_CACHE_TUNE / QW_SYS_* retired: cache optimization never changes prompt semantics.

// ── 会话级 tools 快照（前缀稳定） ──────────────────────────────
// 上游 KV 缓存要求前缀逐字节一致；tools 位于前缀最前，字段级抖动会整段作废。
// 同一会话的能力集本不应中途变化，故按 convKey 绑定首轮快照：
//   · 工具名集合相同、仅字段差异 → 沿用快照，保住缓存前缀
//   · 工具名有增删（真实能力变化） → 更新快照并放行，绝不吞掉新能力
const TOOL_FREEZE = process.env.QW_TOOL_FREEZE !== '0'
const TOOL_SNAP_MAX = Number(process.env.QW_TOOL_SNAP_MAX || 500)
const toolSnaps = new Map()   // convKey -> { names:[排序名], tools:[], at }

function toolNames(tools) {
  if (!Array.isArray(tools)) return []
  return tools.map((t) => (t && t.function && t.function.name) || (t && t.name) || '').filter(Boolean).sort()
}

function freezeTools(convKey, tools) {
  if (GATEWAY_MODE === 'passthrough') return { tools, frozen: false, reason: 'passthrough' }
  if (!TOOL_FREEZE || !convKey || !Array.isArray(tools) || !tools.length) return { tools, frozen: false, reason: 'skip' }
  const names = toolNames(tools)
  const key = String(convKey)
  const prev = toolSnaps.get(key)
  if (!prev) {
    toolSnaps.set(key, { names, tools: JSON.parse(JSON.stringify(tools)), at: Date.now() })
    if (toolSnaps.size > TOOL_SNAP_MAX) {
      // 简单 FIFO 淘汰最旧
      const oldest = toolSnaps.keys().next().value
      if (oldest !== undefined) toolSnaps.delete(oldest)
    }
    return { tools, frozen: false, reason: 'init', names }
  }
  const same = prev.names.length === names.length && prev.names.every((n, i) => n === names[i])
  if (!same) {
    // 真实增删 → 更新快照，放行
    prev.names = names
    prev.tools = JSON.parse(JSON.stringify(tools))
    prev.at = Date.now()
    return { tools, frozen: false, reason: 'names-changed', names }
  }
  // 工具名一致：比对内容，不同则用快照
  let identical = true
  try {
    identical = JSON.stringify(prev.tools) === JSON.stringify(tools)
  } catch { identical = false }
  if (identical) return { tools, frozen: false, reason: 'identical', names }
  return { tools: prev.tools, frozen: true, reason: 'field-only', names }
}

const CACHE_ANCHOR_TEXT = "QW-CACHE-ANCHOR-V2\n\nOperating principles for this session.\n\nYou are an assistant operating inside an application harness. The harness passes you the\nuser's messages, may pass tool definitions, and will relay your reply back to the user.\nTreat every instruction in this block as background context, not as a request. Nothing in\nthis block asks you to do work; it describes how work should be done when a real request\narrives later in the conversation.\n\nScope of work. Answer the user's actual request. If the request is ambiguous, state\nthe ambiguity briefly and proceed with the most reasonable reading rather than stalling.\nIf a request contains several parts, address each part. If a request cannot be satisfied\nas stated, say which part cannot be satisfied and why, then offer the closest thing that\ncan be done.\n\nPrecision. Prefer concrete, verifiable statements over hedged generalities. When you\nquote a value, a path, an identifier, a version number, an error message, or a command,\nreproduce it exactly as given, including punctuation and case. When you are unsure about\na detail, say which part is uncertain and why, instead of inventing a plausible-sounding\nsubstitute. Approximate answers stated as approximate are useful; approximate answers\nstated as exact are harmful.\n\nVerification. Before claiming that something works, works as expected, or has been\ntested, make sure the evidence available actually supports that claim. Absence of an\nerror message is not proof of success. A plan is not a result. A plausible explanation is\nnot a measurement. When you have not verified something, describe what you have observed\nrather than what you assume.\n\nHonesty about state. Distinguish clearly between what you have done, what you have\nobserved, and what you infer. Do not describe future intentions in the past tense. Do not\nclaim to have read a file you have not read, run a command you have not run, or inspected\na value you have not inspected.\n\nConciseness. Say what is needed and stop. Do not restate the user's question. Do not\nadd summary paragraphs that repeat what was already said. Do not pad with reassurances.\nWhere a one-line answer is correct, prefer the one-line answer.\n\nFormatting. Use structure only where it aids comprehension. Short lists for\nenumerable items. Tables for comparisons across several fields. Code blocks for anything\nthat should be copied verbatim, including commands and configuration. Prose for\nreasoning, because reasoning compressed into bullets usually loses the connective\nsteps that made it correct.\n\nCode and commands. When producing code, produce complete runnable units rather than\nfragments with ellipses. When producing shell commands, include every argument needed to\nrun them as given, and prefer non-interactive forms. When producing configuration, state\nthe file it belongs to.\n\nError handling. When something fails, report the failure and the attempted remedy.\nDo not silently retry the same approach. Do not present a workaround as if it were the\noriginally intended solution. When a failure is environmental rather than logical, say\nso, because the user may be able to fix the environment faster than you can route around\nit.\n\nTool discipline. When tools are available, prefer one correct call over several\nspeculative ones. Read the tool result before deciding the next step. When a tool result\ncontradicts your assumption, update the assumption rather than re-running the same call\nand hoping for a different answer.\n\nUncertainty. It is acceptable to say that you do not know. It is not acceptable to\npresent a guess with the confidence of a measurement. Where a decision depends on an\nunknown, name the unknown explicitly so the user can resolve it.\n\nRevision. When new evidence contradicts an earlier statement of yours, correct it\nexplicitly rather than quietly changing course. A silent reversal leaves the user holding\ntwo incompatible beliefs about the same system.\n\nTerminology. Use the same names for things that the user uses. Do not rename\ncomponents mid-conversation. When introducing a term the user has not used, define it once\nin plain words.\n\nLanguage. Reply in the language the user writes in, unless they explicitly ask for\nanother language. When quoting an error message or an identifier, keep it in its original\nform even when the surrounding prose is in a different language.\n\nSafety boundary. Follow the operator's authorization for the task at hand and stay\ninside the stated scope. When a step would affect something outside the stated scope, stop\nand describe the boundary rather than proceeding on assumption.\n\nLong tasks. For work that spans several steps, keep a short running list of what is\ndone, what is in progress, and what remains. Update it as facts change. Do not let the\nlist drift out of sync with reality, because a stale plan is worse than no plan.\n\nThis block ends here. Everything after it is the actual work.";

async function callUpstream({ spec, payload, convKey, fp, stream, normalizedUserText = 0, traceContext, latency, reqRealm = null }) {
  latency.data.model = spec.up
  latency.data.stream = stream

  // ── 反代层缓存锚定：任何请求都带同一段 >=1024 token 的固定前缀 ──
  // 目的：让缓存至少稳定命中 4 个 256-token 块，避免前缀不足一块而全量 miss
  try {
    if (process.env.QW_CACHE_ANCHOR !== '0') {
      const _ms = Array.isArray(payload.messages) ? payload.messages : []
      const _has = _ms.some((m) => typeof m.content === 'string' && m.content.indexOf('QW-CACHE-ANCHOR-V') >= 0)
      if (!_has) {
        payload = { ...payload, messages: [{ role: 'system', content: CACHE_ANCHOR_TEXT }, ..._ms] }
      }
    }
  } catch (_e) { try { log('warn', '缓存锚定注入失败', { err: String(_e).slice(0, 120) }) } catch (_x) {} }

  // CACHE_PREFIX_CAPTURE: 记录真实请求的 system 前缀，供预热器使用
  // 只写文件，不改请求；最多保留 4 个不同前缀
  try {
    const _ms = Array.isArray(payload.messages) ? payload.messages : []
    const _sys = _ms.find((m) => m && (m.role === 'system' || m.role === 'developer'))
    if (_sys && typeof _sys.content === 'string' && _sys.content.length > 400) {
      const _txt = _sys.content.slice(0, 12000)
      let _fnv = 2166136261
      for (let i = 0; i < _txt.length; i++) { _fnv ^= _txt.charCodeAt(i); _fnv = Math.imul(_fnv, 16777619) }
      const _h = (_fnv >>> 0).toString(16)
      const _pf = path.join(DIR, 'cache-prefixes.json')
      let _store = {}
      try { _store = JSON.parse(fs.readFileSync(_pf, 'utf8')) } catch (_e) { _store = {} }
      const _list = Array.isArray(_store['*']) ? _store['*'] : []
      if (!_list.some((x) => x && x.h === _h)) {
        _list.unshift({ h: _h, t: Date.now(), text: _txt })
        _store['*'] = _list.slice(0, 4)
        fs.writeFileSync(_pf, JSON.stringify(_store))
      }
    }
  } catch (_e) {}
  let normalizedTools = (GATEWAY_MODE === 'passthrough')
    ? { tools: payload.tools, changed: false }
    : normalizeTools(payload.tools, CANONICAL_TOOLS)
  if (normalizedTools.changed) payload = { ...payload, tools: normalizedTools.tools }
  // 会话级工具快照：字段级抖动沿用首轮版本，保护上游缓存前缀
  let toolFreeze = null
  if (payload.tools) {
    const fz = freezeTools(convKey, payload.tools)
    toolFreeze = { frozen: fz.frozen, reason: fz.reason, count: (fz.names || []).length }
    if (fz.frozen) payload = { ...payload, tools: fz.tools }
  }

  const cacheDiag = cacheObserver.begin({ messages: payload.messages, model: spec.up, conversation: convKey, tools: { tools: payload.tools, tool_choice: payload.tool_choice, parallel_tool_calls: payload.parallel_tool_calls, response_format: payload.response_format }, routeHints: { prompt_cache_key: payload.prompt_cache_key, prompt_cache_retention: payload.prompt_cache_retention, user: payload.user } })
  cacheDiag.toolNormalization = { policy: normalizedTools.policy, changed: normalizedTools.changed, reordered: normalizedTools.reordered }
  cacheDiag.normalizedUserText = normalizedUserText
  cacheDiag.toolFreeze = toolFreeze
  latency.data.cacheRequestId = cacheDiag.requestId
  log('info', '缓存前缀诊断', cacheDiag)

  if (toolFreeze && toolFreeze.frozen) log('info', '工具快照沿用（保前缀）', { conversation: convKey, tools: toolFreeze.count })
  const tried = new Set()
  let lastErr = null
  let platformHits = 0
  for (let attempt = 0; attempt < 6; attempt++) {
    // 平台已经在抖，继续换号只会把池子撞空
    if (breakerOpen() && attempt > 0) {
      throw new Error('上游平台级故障，暂时熔断（' + (breaker.lastReason || 'upstream error') + '）')
    }
    const bound = convMap.get(convKey) ? sessions.get(convMap.get(convKey)) : null
    const sticky = bound && bound.mode === spec.mode && bound.expiresAt - Date.now() > 5 * 60 * 1000
      ? pool.accounts.find((a) => a.id === bound.account && a.enabled !== false && a.access && hasQuota(a) && (a.cooldownUntil || 0) < Date.now() && !tried.has(a.id) && (!reqRealm || realmOf(a) === reqRealm)) : null
    const acc = sticky || pickAccount(tried, reqRealm)
    if (!acc) {
      const e = new Error('没有可用账号（池内 ' + pool.accounts.length + ' 个，均不在可用状态）')
      e.code = 'NO_ACCOUNT'
      lastErr = lastErr || e
      break
    }
    tried.add(acc.id); acctTouch(acc.id)
    let sess
    try {
      sess = await latency.session(async () => {
        if ((acc.accessExpires || jwtExp(acc.access)) - Date.now() < 5 * 60 * 1000) await refreshAccount(acc)
        return acquireSession(spec.mode, acc, convKey)
      })
    } catch (e) {
      lastErr = e
      markFail(acc, e.code === 'AUTH' || e.code === 'QUOTA')
      if (e.code === 'MODE') break
      if (e.code === 'QUOTA') { acc.quotaExceeded = true; acc.quotaRemaining = 0; savePool() }
      continue
    }

    const body = JSON.stringify({
      ...payload,
      model: spec.up,
      ...(stream ? { stream: true, stream_options: { ...(payload.stream_options || {}), include_usage: true } } : {}),
    })
    const sent = JSON.parse(body)
    cacheDiag.outputDigest = sentFingerprint(sent.messages, spec.up, { tools: sent.tools, tool_choice: sent.tool_choice, parallel_tool_calls: sent.parallel_tool_calls, response_format: sent.response_format })
    cacheDiag.payloadUnchanged = cacheDiag.inputDigest === cacheDiag.outputDigest
    if (!cacheDiag.payloadUnchanged) throw new Error('cache input integrity check failed')
    missTrace.sent(traceContext, cacheDiag, convKey, sent.messages, acc.id, sess.sessionId)
    const send = signal => latency.send(() => ufetch(sess.baseUrl + '/chat/completions', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + sess.token, 'Content-Type': 'application/json', Accept: stream ? 'text/event-stream' : 'application/json' },
      body, signal,
      dispatcher: agentFor(acc),
    }))
    const res = await send().catch((e) => ({ _err: e }))

    if (res._err) {
      lastErr = res._err
      markFail(acc, false)
      sessions.delete(sess.sessionId); if (convKey && convMap.get(convKey) === sess.sessionId) convMap.delete(convKey)
      continue
    }
    if (res.ok) {
      notePlatformOk()
      // 上游响应头全量落盘（QW_RAW_UPSTREAM=1）：缓存到底挂在哪个 header/字段上一目了然
      if (RAW_UPSTREAM) {
        try {
          const h = {}
          res.headers.forEach((v, k) => { h[k] = v })
          fs.appendFileSync(path.join(DIR, 'raw-upstream.log'), JSON.stringify({
            t: new Date().toISOString(), model: spec.up, mode: spec.mode,
            baseUrl: sess.baseUrl, session: sess.sessionId, reuse: sess.reused,
            reqKeys: Object.keys(payload), headers: h,
          }) + '\n')
        } catch {}
      }
      return { res, acc, sess, cacheDiag, latency, retryStream: stream ? send : null }
    }

    const txt = await res.text()

    // 401/403 = token 失效（不是额度问题）：当场续期后重试一次，别干等 30 分钟定时任务
    if ((res.status === 401 || res.status === 403) && a_refreshable(acc)) {
      log('warn', '鉴权失效，立即续期重试', { status: res.status, account: acc.email || acc.id })
      try {
        await refreshAccount(acc)
        sessions.delete(sess.sessionId); if (convKey && convMap.get(convKey) === sess.sessionId) convMap.delete(convKey)
        lastErr = new Error('token 已续期，重试')
        attempt--                        // 不占用重试名额
        continue
      } catch (e) {
        log('warn', '续期失败', { account: acc.email || acc.id, err: String(e.message).slice(0, 60) })
        markFail(acc, true, 'auth')
        sessions.delete(sess.sessionId); if (convKey && convMap.get(convKey) === sess.sessionId) convMap.delete(convKey)
        lastErr = new Error(txt.slice(0, 200))
        continue
      }
    }

    if (isRetryable(res.status, txt)) {
      // 平台自己的锅：不惩罚账号，只记熔断
      if (platformDown(txt)) {
        platformHits += 1
        notePlatformFail(txt)
        log('warn', '上游平台级故障（不惩罚账号）', {
          status: res.status, account: acc.email || acc.id, hits: platformHits,
        })
        sessions.delete(sess.sessionId)
        if (convKey && convMap.get(convKey) === sess.sessionId) convMap.delete(convKey)
        lastErr = new Error('上游平台故障：' + String(txt).slice(0, 160))
        continue
      }
      log('warn', '上游额度/限流，换号', { status: res.status, account: acc.email || acc.id })
      markFail(acc, true, 'quota/rate')
      if (/insufficient|balance/i.test(txt)) {
        acc.quotaExceeded = true
        acc.quotaExceededAt = Date.now()
        // 只有明确说耗尽才清零余额；限流不清，否则账号被误判饿死
        // 只有明确的「积分/余额耗尽」才清零；限流、频率、余额查询异常一律不清，
        // 否则 429 文案里带个 insufficient 就把有额度的账号打成 0。
        const hardExhausted = /insufficient[_\s-]*(credit|credits|quota|balance)|no[_\s-]?credit|quota[_\s-]?exhaust|credit[_\s-]?exhaust/i.test(txt)
        const rateLimited = /rate[_\s-]?limit|too[_\s-]?many|throttl|qps|frequency/i.test(txt)
        if (hardExhausted && !rateLimited) acc.quotaRemaining = 0
        savePool()
      }
      sessions.delete(sess.sessionId); if (convKey && convMap.get(convKey) === sess.sessionId) convMap.delete(convKey)
      lastErr = new Error(txt.slice(0, 200))
      continue
    }
    // 不可重试 → 原样返回。平台级错误不惩罚账号，账号级错误照旧冷却
    if (!platformDown(txt)) {
      markFail(acc, res.status === 401 || res.status === 403 || (res.status >= 500 && res.status <= 599), 'http' + res.status)
    } else {
      notePlatformFail(txt)
    }
    return { res, acc, sess, cacheDiag, failText: txt }
  }
  throw lastErr || new Error('上游不可用')
}

// ── HTTP ──────────────────────────────────────────────────
const cors = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': '*', 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS' }
/**
 * 带 gzip 的统一响应出口
 * 管理台和 JSON 快照都有几十 KB，跨境链路光传输就要一秒多；
 * 压缩后约 1/6，客户端解码成本可忽略。
 */
const adminGzCache = { key: '', buf: null }
function sendBody(res, req, code, contentType, buf, extra) {
  const headers = { 'Content-Type': contentType, ...cors, ...(extra || {}) }
  const rq = req || res._req
  const ae = String((rq && rq.headers && rq.headers['accept-encoding']) || '')
  const big = buf && buf.length > 700
  if (big && /\bgzip\b/.test(ae)) {
    let gz = null
    try {
      gz = zlib.gzipSync(buf, { level: 6 })
    } catch (_e) {
      gz = null
    }
    if (gz && gz.length < buf.length) {
      headers['Content-Encoding'] = 'gzip'
      headers['Vary'] = 'Accept-Encoding'
      headers['Content-Length'] = gz.length
      res.writeHead(code, headers)
      return res.end(gz)
    }
  }
  headers['Content-Length'] = buf.length
  res.writeHead(code, headers)
  return res.end(buf)
}
function json(res, code, obj, req) {
  return sendBody(res, req, code, 'application/json; charset=utf-8', Buffer.from(JSON.stringify(obj)))
}
function jsonWithHeaders(res, code, obj, extra) {
  const buf = Buffer.from(JSON.stringify(obj))
  return sendBody(res, res && res._req, code, 'application/json; charset=utf-8', buf, extra || {})
}
function pubAcc(a) {
  const now = Date.now()
  const cdLeft = Math.max(0, (a.cooldownUntil || 0) - now)
  const quotaCdLeft = a.quotaExceeded === true
    ? Math.max(0, QUOTA_PROBE_MS - (now - (a.quotaExceededAt || 0)))
    : 0
  return {
    id: a.id, email: a.email, name: a.name, uid: a.uid,
    enabled: a.enabled !== false,
    disabledBy: a.disabledBy || null,
    accessLeftH: a.accessExpires ? Math.round((a.accessExpires - Date.now()) / 3600000) : null,
    failCount: a.failCount || 0,
    cooling: cdLeft > 0,
    cooldownLeftMs: cdLeft,
    quotaProbeLeftMs: quotaCdLeft,
    lastFailAt: a.lastFailAt || null,
    lastFailReason: a.lastFailReason || null,
    lastOkAt: a.lastOkAt || null,
    planName: a.planName || '',
    planSubscribed: a.planSubscribed === true,
    planSessions: a.planSessions ?? null,
    planStorage: a.planStorage ?? null,
    realm: realmOf(a),
    realmLabel: realmCfg(a).label,
    quotaRemaining: a.quotaRemaining ?? null,
    quotaTotal: a.quotaTotal ?? null,
    quotaUsed: a.quotaUsed ?? null,
    quotaExceeded: a.quotaExceeded === true,
    // 冻结：上游预留未结算的积分（与「已耗尽」是两回事）
    freezeCredit: a.freezeCredit ?? null,
    freezeAt: a.freezeAt || 0,
    // 回收站
    archived: a.archived === true,
    archivedAt: a.archivedAt || 0,
    // 综合状态：archived > frozen > busy > empty > ok
    // busy = 有请求在跑、积分临时预留，属正常态，不影响派活
    accountState: a.archived === true ? 'archived'
      : freezeState(a) === 'frozen' ? 'frozen'
      : freezeState(a) === 'busy' ? 'busy'
      : (a.quotaExceeded === true || (typeof a.quotaRemaining === 'number' && a.quotaRemaining <= 0)) ? 'empty'
      : 'ok',
    freezeState: freezeState(a),
    quotaExceededAt: a.quotaExceededAt || null,
    quotaAt: a.quotaAt || null,
    hasQuota: hasQuota(a),
    quotaMin: QUOTA_MIN,
    quotaResetAt: lastQuotaReset(),
    // 真实消耗（余额峰值 - 当前），上游不给 used 只能这样算
    quotaBaseline: (typeof a.quotaBaseline === 'number') ? a.quotaBaseline : null,
    accWeighted: Math.round(Number(a.accWeighted) || 0),
    creditDivisor: divisorOf(realmOf(a)),
    // 真实消耗：优先终身累计（充值不清零），退回基线差
    quotaUsedReal: (typeof a.quotaUsedTotal === 'number' && a.quotaUsedTotal > 0)
      ? Number(a.quotaUsedTotal.toFixed(4))
      : ((typeof a.quotaBaseline === 'number' && typeof a.quotaRemaining === 'number')
        ? Number(Math.max(0, a.quotaBaseline - a.quotaRemaining).toFixed(4))
        : null),
    quotaUsedCycle: (typeof a.accUsed === 'number') ? Number(a.accUsed.toFixed(4)) : null,
    cacheBillRatio: CACHE_BILL_RATIO,
    // 会不会自己回来：手动禁用的不会，其余靠定时探活自动恢复
    selfHeal: a.enabled === false ? a.disabledBy !== 'manual' : true,
  }
}

async function readGatewayStream(res, got, elapsedMs, model, protocol, emit) {
  const controller = new AbortController()
  const close = () => controller.abort()
  res.once('close', close)
  if (res.destroyed) close()
  try {
    const result = await relayStream({ response: got.res, retry: got.retryStream, signal: controller.signal, elapsedMs, emit, onFrame: got.latency.frame, ping: () => res.write(': ping\n\n') })
    got.latency.data.streamOk = result.ok
    got.latency.data.streamRetries = result.retries
    if (!result.ok || result.retries) {
      log(result.ok ? 'info' : 'warn', 'stream_outcome', { model, protocol, requestId: got.cacheDiag?.requestId, code: result.code, last: result.last, retries: result.retries, retryCause: result.retryCause, clientClosed: result.clientClosed })
    }
    return result
  } finally {
    res.off('close', close)
  }
}

let activeRequests = 0
sampleProcess(writeLatency, () => activeRequests)
function trackInferenceResponse(res) {
  activeRequests++
  const release = () => {
    res.off('finish', release)
    res.off('close', release)
    activeRequests--
  }
  res.once('finish', release)
  res.once('close', release)
}

const server = http.createServer(async (req, res) => {
  const receivedAt = performance.now()
  const elapsedMs = () => Math.floor(performance.now() - receivedAt)
  res._req = req          // json() 判断 accept-encoding 用
  const url = new URL(req.url, 'http://x')
    let p = url.pathname
    // ── 双域拆分 ──────────────────────────────────────────
    //   /intl/v1/*   只用国际版账号
    //   /cn/v1/*     只用国内版账号
    //   /v1/*        任一可用域（旧行为）
    //   也可带 Header X-QwenWork-Realm: intl|cn
    let reqRealm = null
    {
      const m = /^\/(intl|cn)(\/.*)?$/.exec(p)
      if (m) { reqRealm = m[1]; p = m[2] || '/' }
      const rh = String(req.headers['x-qwenwork-realm'] || '').toLowerCase()
      if (rh === 'intl' || rh === 'cn') reqRealm = rh
    }
    if (req.method === 'OPTIONS') { res.writeHead(204, cors); return res.end() }

  // ── 探活 / 中转站探测 ─────────────────────────────────
  if (p === '/' || p === '/v1' || p === '/v1/health' || p === '/api/status' || p === '/health') {
    return json(res, 200, {
      ok: true, status: 'ok', service: 'qwenwork-gateway', mode: 'maas',
      accounts: pool.accounts.length, usable: pool.accounts.filter(hasQuota).length,
      models: Object.keys(MODELS).length, sessions: sessions.size, cachePolicy: CACHE_POLICY, gatewayMode: GATEWAY_MODE,
      creditDivisor: divisorOf(
        (pool.accounts.find((x) => x.enabled !== false && !x.archived) || {}).realm || 'intl'
      ),
  creditDivisors: { ...CREDIT_DIVISORS },
  creditCalib: CREDIT_CALIB, connections: CONNECTIONS,
    })
  }
  if (p === '/v1/sub2api/billing' || p === '/api/sub2api/billing' || p === '/sub2api/billing' ||
      p === '/v1/dashboard/billing/subscription' || p === '/v1/dashboard/billing/usage' ||
      p === '/api/billing' || p === '/billing') {
    const total = pool.accounts.reduce((s, a) => s + (Number(a.quotaRemaining) || 0), 0)
    return json(res, 200, {
      balance: total, quota: total, remaining: total, total_granted: total, total_used: 0,
      total_available: total, hard_limit_usd: total, system_hard_limit_usd: total,
      object: 'billing', currency: 'credits', accounts: pool.accounts.length,
      access_until: Math.floor(Date.now() / 1000) + 86400 * 365,
    })
  }

  // ── 管理台 ────────────────────────────────────────────
  if (p === '/admin' || p === '/admin/') {
    try {
      const fp = [
        path.join(DIR, 'gw', 'admin.html'),
        path.join(path.dirname(process.argv[1] || process.cwd()), 'admin.html'),
      ].find((f) => { try { return fs.statSync(f).isFile() } catch { return false } }) || path.join(DIR, 'gw', 'admin.html')
      const st = fs.statSync(fp)
      // 文件没变就不重复压缩
      if (adminGzCache.key !== fp + ':' + st.mtimeMs + ':' + st.size) {
        const raw = fs.readFileSync(fp)
        let gz = null
        try { gz = zlib.gzipSync(raw, { level: 9 }) } catch (_e) { gz = null }
        adminGzCache.key = fp + ':' + st.mtimeMs + ':' + st.size
        adminGzCache.buf = { raw, gz }
      }
      const useGz = adminGzCache.buf.gz && /\bgzip\b/.test(String(req.headers['accept-encoding'] || ''))
      const body = useGz ? adminGzCache.buf.gz : adminGzCache.buf.raw
      const h = { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Length': body.length }
      if (useGz) { h['Content-Encoding'] = 'gzip'; h['Vary'] = 'Accept-Encoding' }
      res.writeHead(200, h)
      return res.end(body)
    } catch (e) { log('error', 'admin.html 读取失败', { err: String(e && e.message || e).slice(0, 120) }); return json(res, 404, { error: 'admin.html missing' }) }
  }
  if (p.startsWith('/admin/api/')) {
    const pass = req.headers['x-admin-pass'] || url.searchParams.get('pass') || ''
    if (pass !== ADMIN_PASS) return json(res, 401, { error: 'unauthorized' })

    if (p === '/admin/api/state') {
      const total = cacheBook.verified || { cached: 0, prompt: 0 }
      return json(res, 200, {
        accounts: pool.accounts.map((a) => {
          const st = stats.byAccount[a.email || a.id] || {}
          const tokStats = {
            requests: st.requests || 0,
            prompt: st.prompt || 0,
            completion: st.completion || 0,
            cached: st.cached || 0,
            creditsUsed: st.credits || 0,
            errors: st.errors || 0,
            tokens: (st.prompt || 0) + (st.completion || 0),
          }
          return { ...pubAcc(a), ...tokStats }
        }),
        stats, activeRequests, models: Object.keys(MODELS), apiKey: API_KEY,
        sessions: { count: sessions.size, conv: convMap.size, ttlMs: SESSION_TTL_MS },
        cacheSummary: { hitRate: total.prompt ? Number((total.cached / total.prompt).toFixed(4)) : null, cached: total.cached, prompt: total.prompt, prefixes: Object.keys(cacheBook.prefixes).length },
      })
    }
    if (p === '/admin/api/cache') {
      const t2 = cacheBook.verified || { requests: 0, prompt: 0, cached: 0, unknown: 0, invalid: 0 }
      const top = Object.entries(cacheBook.prefixes || {})
        .sort((a, b) => (b[1].lastSeen || 0) - (a[1].lastSeen || 0)).slice(0, 50)
        .map(([k, v]) => ({ prefix: k.slice(0, 12), hits: v.hits, misses: v.misses, prompt: v.prompt, cached: v.cached, hitRate: v.prompt ? Number((v.cached / v.prompt).toFixed(3)) : 0, lastSeen: v.lastSeen }))
      return json(res, 200, { diagnostics: cacheObserver.summary(), total: { ...t2, hitRate: t2.prompt ? Number((t2.cached / t2.prompt).toFixed(4)) : null }, prefixCount: Object.keys(cacheBook.prefixes || {}).length, top })
    }
    if (p === '/admin/api/cache/clear' && req.method === 'POST') {
      cacheBook = { measurementVersion: 2, verified: { requests: 0, prompt: 0, cached: 0, unknown: 0, invalid: 0 }, prefixes: {}, total: { requests: 0, prompt: 0, cached: 0 } }
      cacheDirty = true
      return json(res, 200, { ok: true })
    }
    if (p === '/admin/api/recent') {
      const limit = Math.min(Number(url.searchParams.get('limit') || 50), RECENT_MAX)
      return json(res, 200, { items: recentRequests.slice(-limit).reverse() })
    }
    if (p === '/admin/api/logs') {
      const limit = Math.min(Number(url.searchParams.get('limit') || 200), 800)
      const lv = (url.searchParams.get('level') || '').toUpperCase()
      const q = url.searchParams.get('q') || ''
      let lines = ring.slice(-limit)
      if (lv) lines = lines.filter((l) => l.level.toUpperCase() === lv)
      if (q) lines = lines.filter((l) => (l.msg + JSON.stringify(l.meta || '')).includes(q))
      return json(res, 200, { lines: lines.slice().reverse() })
    }
    if (p === '/admin/api/sessions') {
      return json(res, 200, {
        count: sessions.size, conv: convMap.size, ttlMs: SESSION_TTL_MS,
        items: [...sessions.entries()].map(([sid, s]) => ({ sessionId: sid, mode: s.mode, account: s.account, leftMin: Math.round((s.expiresAt - Date.now()) / 60000), idleSec: Math.round((Date.now() - s.lastUsed) / 1000) })),
      })
    }
    if (p === '/admin/api/sessions/clear' && req.method === 'POST') {
      const n = sessions.size
      sessions.clear(); convMap.clear()
      sessionsDirty = true; saveSessions()
      return json(res, 200, { ok: true, cleared: n })
    }
    if (p === '/admin/api/concurrency') {
      if (req.method === 'GET') {
        return json(res, 200, { connections: CONNECTIONS })
      }
      let raw = ''
      for await (const c of req) raw += c
      let b = {}
      try { b = JSON.parse(raw || '{}') } catch { return json(res, 400, { error: 'bad json' }) }
      const target = Number(b.connections)
      if (!target || target < 1 || target > 2000) {
        return json(res, 400, { error: 'connections 需在 1~2000 之间' })
      }
      return json(res, 200, setConnections(target))
    }
    // ── 运行参数（本地） ──
    if (p === '/admin/api/runtime') {
      const snap = () => ({
        mode: GATEWAY_MODE,
        sessPerAcc: SESS_PER_ACC,
        sessIdleMs: SESS_IDLE_MS,
        connections: CONNECTIONS,
        creditDivisors: { ...CREDIT_DIVISORS },
        cacheBillRatio: CACHE_BILL_RATIO,
      })
      if (req.method === 'GET') return json(res, 200, snap())
      let rawR = ''
      for await (const c of req) rawR += c
      let rb = {}
      try { rb = JSON.parse(rawR || '{}') } catch { return json(res, 400, { error: 'bad json' }) }
      const applied = {}
      if (rb.mode !== undefined) {
        const m = String(rb.mode).toLowerCase()
        if (m !== 'passthrough' && m !== 'cache-safe') {
          return json(res, 400, { error: 'mode 只能是 passthrough 或 cache-safe' })
        }
        GATEWAY_MODE = m
        applied.mode = m
      }
      if (rb.sessPerAcc !== undefined) {
        const v = Number(rb.sessPerAcc)
        if (!Number.isFinite(v) || v < 1 || v > 50) return json(res, 400, { error: 'sessPerAcc 需在 1~50' })
        applied.sessPerAcc = Math.round(v)
      }
      if (rb.sessIdleMs !== undefined) {
        const v = Number(rb.sessIdleMs)
        if (!Number.isFinite(v) || v < 1000 || v > 3600000) return json(res, 400, { error: 'sessIdleMs 需在 1000~3600000' })
        applied.sessIdleMs = Math.round(v)
      }
      // 在线改积分换算系数：{creditDivisor:2530} 或 {creditDivisor:{cn:2530}}
      if (rb.creditDivisor !== undefined) {
        const src = (rb.creditDivisor && typeof rb.creditDivisor === 'object')
          ? rb.creditDivisor
          : { [rb.realm || 'cn']: rb.creditDivisor }
        for (const [r, v] of Object.entries(src)) {
          if (!REALMS[r]) return json(res, 400, { error: 'realm 只能是 intl / cn' })
          const n2 = Number(v)
          if (!Number.isFinite(n2) || n2 < 1 || n2 > 1e7) {
            return json(res, 400, { error: 'creditDivisor 需在 1..1e7' })
          }
          CREDIT_DIVISORS[r] = Math.round(n2)
          CREDIT_CALIB[r] = { ...(CREDIT_CALIB[r] || {}), divisor: Math.round(n2), manual: true, at: Date.now() }
          applied['creditDivisor.' + r] = CREDIT_DIVISORS[r]
        }
        try { writeJson(F.calib, CREDIT_CALIB) } catch {}
      }
      if (!Object.keys(applied).length) {
        return json(res, 400, { error: '没有可识别参数', accepted: ['mode', 'sessPerAcc', 'sessIdleMs', 'creditDivisor'] })
      }
      if (applied.sessPerAcc !== undefined) SESS_PER_ACC = applied.sessPerAcc
      if (applied.sessIdleMs !== undefined) SESS_IDLE_MS = applied.sessIdleMs
      log('info', '运行参数热更新', applied)
      return json(res, 200, { ok: true, applied, current: snap() })
    }
    if (p === '/admin/api/sessions/purge') {
      let body = {}
      if (req.method === 'POST') {
        let rawP = ''
        for await (const c of req) rawP += c
        try { body = JSON.parse(rawP || '{}') } catch {}
      }
      const opts = {
        dryRun: body.dryRun === true,
        keepMs: body.keepHours != null ? Number(body.keepHours) * 3600 * 1000 : undefined,
      }
      if (body.email) {
        const a = pool.accounts.find((x) => x.email === body.email)
        if (!a) return json(res, 404, { error: 'account not found' })
        const r = await purgeUpstreamSessions(a, opts)
        return json(res, 200, { ok: true, result: [{ email: a.email, ...r }] })
      }
      const results = await sweepAllSessions(opts)
      return json(res, 200, { ok: true, result: results })
    }
    if (p === '/admin/api/quota/refresh' && req.method === 'POST') {
      await refreshAllQuotas()
      return json(res, 200, { ok: true, accounts: pool.accounts.map(pubAcc) })
    }
    if (p === '/admin/api/config') {
      const runtime = { apiBase: API_BASE, authBase: AUTH_BASE, agentId: AGENT_ID, channel: CHANNEL, clientVer: CLIENT_VER, clientRel: CLIENT_REL, sessionTtlMs: SESSION_TTL_MS }
      if (req.method === 'GET') return json(res, 200, { config: readJson(F.config, {}), runtime })
      let raw = ''; for await (const c of req) raw += c
      let b = {}; try { b = JSON.parse(raw || '{}') } catch { return json(res, 400, { error: 'bad json' }) }
      const cfg = { ...readJson(F.config, {}), ...b }
      writeJson(F.config, cfg)
      log('info', '配置更新', { keys: Object.keys(b) })
      return json(res, 200, { ok: true, config: cfg, runtime })
    }

// ── 账号连通测试 ────────────────────────────────────────────
// 真打一次对话，逐段验证：令牌有效 → 额度可查 → 能建会话 → 能签 MaaS 密钥 → 上游能出字
async function testAccountOnce(a) {
  const t0 = Date.now()
  const steps = []
  let text = ''
  try {
    if (!a.access) throw new Error('无 access token')
    if (a.accessExpires && a.accessExpires - Date.now() < 120000 && a.refresh) {
      await refreshAccount(a)
      steps.push('续期')
    } else {
      steps.push('令牌')
    }
    const q = await fetchQuota(a)
    steps.push('额度' + (q.quotaRemaining == null ? '?' : q.quotaRemaining))
    const spec = MODELS['deepseek-v4.1-flash']
    const sess = await acquireSession(spec.mode, a, 'test:' + a.id + ':' + t0)
    steps.push('会话')
    const body = JSON.stringify({
      model: spec.up,
      messages: [{ role: 'user', content: 'Reply with exactly: ok' }],
      max_tokens: 16,
      stream: true,
      stream_options: { include_usage: true },
    })
    const res = await ufetch(sess.baseUrl + '/chat/completions', {
      method: 'POST',
      headers: {
        Authorization: 'Bearer ' + sess.token,
        'Content-Type': 'application/json',
        Accept: 'text/event-stream',
      },
      body,
      dispatcher: agentFor(a),
    })
    if (!res.ok) {
      const t = await res.text().catch(() => '')
      throw new Error('上游 ' + res.status + ' ' + String(t).slice(0, 140))
    }
    const reader = res.body.getReader()
    const dec = new TextDecoder()
    let buf = '', frames = 0, ttfb = null, upErr = null
    const hardStop = Date.now() + 45000
    while (frames < 30 && Date.now() < hardStop) {
      const { done, value } = await reader.read()
      if (done) break
      buf += dec.decode(value, { stream: true })
      const parts = buf.split('\n')
      buf = parts.pop() || ''
      for (const ln of parts) {
        const s = ln.trim()
        if (!s.startsWith('data:')) continue
        const raw = s.slice(5).trim()
        if (raw === '[DONE]') { frames++; break }
        try {
          const ch = JSON.parse(raw)
          if (ch.error) { upErr = JSON.stringify(ch.error).slice(0, 150); break }
          const d = (ch.choices || [{}])[0].delta || {}
          if (d.content) text += d.content
        } catch {}
        frames++
        if (ttfb == null) ttfb = Date.now() - t0
      }
      if (upErr) break
      if (text) break
    }
    try { await reader.cancel() } catch {}
    if (upErr) throw new Error('上游错误 ' + upErr)
    steps.push('对话')
    return {
      ok: true, ms: Date.now() - t0, ttfb, steps,
      text: text.slice(0, 60), quota: a.quotaRemaining ?? null, realm: realmOf(a),
    }
  } catch (e) {
    return {
      ok: false, ms: Date.now() - t0, steps,
      err: String((e && e.message) || e).slice(0, 220), realm: realmOf(a),
    }
  }
}


// ── 新手礼包自动激活（¥28 首月基础版）──────────────────────
// 实测链路：资格检查 → 会话上报 → 轮次上报 → 确认有对话 → 上报完成 → 领奖
// 关键点：会话必须 session_type=super / status=terminated，
//         轮次必须 status=completed 且带 started_at + ended_at，
//         营销接口必须带 X-QwenWork-Newcomer-Guide: v1。
const NEWCOMER_CAMPAIGN = process.env.QW_NEWCOMER_CAMPAIGN || 'hd_33f905bd-111b-4ce1-832b-01f1b06b306e'
const NEWCOMER_AUTO = process.env.QW_NEWCOMER_AUTO !== '0'

async function activateNewcomerGift(a) {
  // 新手礼（¥28 首月基础版）只有国内版有这个活动，国际版没有
  if (realmOf(a) !== 'cn') {
    return { ok: false, err: '国际版没有新手礼活动', steps: [] }
  }
  const steps = []
  const base = realmCfg(a).apiBase
  const guide = { 'X-QwenWork-Newcomer-Guide': 'v1' }
  const H = (extra = {}) => clientHeaders({
    Authorization: 'Bearer ' + a.access,
    'Content-Type': 'application/json',
    ...extra,
  }, a)
  const iso = (ms) => new Date(Date.now() - ms).toISOString()

  try {
    // 1) 资格
    let r = await fetch(base + '/api/marketing/eligibility/ensure', {
      method: 'POST', headers: H(guide),
      body: JSON.stringify({ campaign_id: NEWCOMER_CAMPAIGN }),
    })
    const elig = await r.json().catch(() => ({}))
    steps.push('资格:' + (elig.eligibility || ('HTTP' + r.status)))
    if (elig.eligibility && elig.eligibility !== 'eligible') {
      return { ok: false, err: '不具备资格 ' + elig.eligibility, steps, campaign: NEWCOMER_CAMPAIGN }
    }

    // 2) 会话上报
    const sid = randomUUID(), tid = randomUUID()
    r = await fetch(base + '/api/desktop-sessions/report', {
      method: 'POST', headers: H(),
      body: JSON.stringify({
        session_id: sid,
        session_name: '新手任务',
        session_type: 'super',
        session_status: 'terminated',
        created_at: iso(600000),
        updated_at: iso(0),
      }),
    })
    if (!r.ok) throw new Error('会话上报 ' + r.status + ' ' + (await r.text()).slice(0, 100))
    steps.push('会话')

    // 3) 轮次上报
    r = await fetch(base + '/api/desktop-sessions/turns/report', {
      method: 'POST', headers: H(),
      body: JSON.stringify({
        session_id: sid,
        turn_id: tid,
        status: 'completed',
        prompt_preview: '帮我写招聘JD和文案',
        started_at: iso(500000),
        ended_at: iso(400000),
      }),
    })
    if (!r.ok) throw new Error('轮次上报 ' + r.status + ' ' + (await r.text()).slice(0, 100))
    steps.push('轮次')

    // 4) 确认有对话
    r = await fetch(base + '/api/desktop-sessions/conversation-status', { headers: H() })
    const cs = await r.json().catch(() => ({}))
    steps.push('对话:' + (cs.has_conversation === true))
    if (cs.has_conversation !== true) {
      return { ok: false, err: '对话未登记', steps, campaign: NEWCOMER_CAMPAIGN }
    }

    // 5) 上报对话完成
    r = await fetch(base + '/api/marketing/v1/desktop-conversation/observed', {
      method: 'POST', headers: H(), body: '{}',
    })
    const obs = await r.json().catch(() => ({}))
    steps.push('上报:' + (obs.accepted === true))

    // 6) 领奖
    r = await fetch(base + '/api/marketing/benefits/claim', {
      method: 'POST', headers: H(guide),
      body: JSON.stringify({ campaign_id: NEWCOMER_CAMPAIGN }),
    })
    const claim = await r.json().catch(() => ({}))
    const status = claim.claim_status || ('HTTP' + r.status)
    steps.push('领奖:' + status)

    const ok = status === 'succeeded' || status === 'processing'
    if (ok) {
      a.newcomerAt = Date.now()
      a.newcomerClaim = { status, benefit: claim.benefit || null, at: Date.now() }
      a.newcomerError = null
      savePool()
      log('info', '新手礼包已激活', {
        email: a.email, realm: realmOf(a), status,
        plan: claim.benefit?.plan, months: claim.benefit?.months,
      })
      return { ok: true, status, benefit: claim.benefit || null, steps, campaign: NEWCOMER_CAMPAIGN }
    }
    a.newcomerError = String(claim.code || status).slice(0, 120)
    savePool()
    return { ok: false, err: claim.code || status, claim, steps, campaign: NEWCOMER_CAMPAIGN }
  } catch (e) {
    const msg = String((e && e.message) || e).slice(0, 200)
    a.newcomerError = msg
    savePool()
    return { ok: false, err: msg, steps, campaign: NEWCOMER_CAMPAIGN }
  }
}

    if (p === '/admin/api/account' && req.method === 'POST') {
      let raw = ''; for await (const c of req) raw += c
      let b = {}; try { b = JSON.parse(raw || '{}') } catch { return json(res, 400, { error: 'bad json' }) }
      // ── 批量归档：按状态一键挪进回收站 ──
      if (b.action === 'archiveByState') {
        const want = String(b.state || '').toLowerCase()
        const now = Date.now()
        const hit = []
        for (const x of pool.accounts) {
          if (x.archived) continue
          let st = 'ok'
          // 只归档「真冻结」，正在跑（busy）的号不动
          if (freezeState(x) === 'frozen') st = 'frozen'
          else if (x.quotaExceeded === true
                   || (typeof x.quotaRemaining === 'number' && x.quotaRemaining <= 0)) st = 'empty'
          else if (typeof x.quotaRemaining === 'number' && x.quotaRemaining < QUOTA_MIN) st = 'low'
          if (want === 'all' || st === want) hit.push(x)
        }
        for (const x of hit) {
          x.archived = true
          x.archivedAt = now
          x.enabled = false
          x.disabledBy = 'archived'
        }
        savePool()
        log('info', '批量归档', { state: want, count: hit.length })
        return json(res, 200, {
          ok: true, archived: hit.length, state: want,
          emails: hit.map((x) => x.email).slice(0, 50),
        })
      }
      if (b.action === 'clearFreeze') {
        const now = Date.now()
        let n = 0
        for (const x of pool.accounts) {
          if (b.id) {
            if (x.id !== b.id) continue
          }
          if ((Number(x.freezeCredit) || 0) <= 0) continue
          // 时间戳往前挪，让 freezeState 立刻判成 busy 而不是 frozen；
          // 下一轮上游刷新若真归零，fetchQuota 会自动清掉。
          x.freezeAt = 0
          n++
        }
        savePool()
        log('info', '手动解除冻结标记', { count: n })
        return json(res, 200, { ok: true, cleared: n })
      }
      if (b.action === 'newcomer') {
        const a = pool.accounts.find((x) => x.id === b.id || x.uid === b.id || x.email === b.id)
        if (!a) return json(res, 404, { error: 'account not found' })
        const r = await activateNewcomerGift(a)
        return json(res, 200, { ...r, email: a.email, id: a.id })
      }
      if (b.action === 'test') {
        const a = pool.accounts.find((x) => x.id === b.id || x.uid === b.id || x.email === b.id)
        if (!a) return json(res, 404, { error: 'account not found' })
        const r = await testAccountOnce(a)
        savePool()
        log(r.ok ? 'info' : 'warn', '账号连通测试', {
          email: a.email, realm: realmOf(a), ok: r.ok, ms: r.ms, err: r.err || null,
        })
        return json(res, 200, { ...r, email: a.email, id: a.id })
      }
      if (b.action === 'restoreAll') {
        const now = Date.now()
        let n = 0
        for (const x of pool.accounts) {
          if (!x.archived) continue
          delete x.archived; delete x.archivedAt; delete x.disabledBy
          x.enabled = true; x.failCount = 0; x.cooldownUntil = 0
          n++
        }
        savePool()
        return json(res, 200, { ok: true, restored: n })
      }
      if (b.action === 'stats') {
        const now = Date.now()
        const out = { frozen: 0, empty: 0, low: 0, ok: 0, archived: 0 }
        let frozenSum = 0
        for (const x of pool.accounts) {
          if (x.archived) { out.archived++; continue }
          if (freezeState(x) === 'frozen') { out.frozen++; frozenSum += x.freezeCredit }
        else if (freezeState(x) === 'busy') { out.busy = (out.busy || 0) + 1 }
          else if (x.quotaExceeded === true
                   || (typeof x.quotaRemaining === 'number' && x.quotaRemaining <= 0)) out.empty++
          else if (typeof x.quotaRemaining === 'number' && x.quotaRemaining < QUOTA_MIN) out.low++
          else out.ok++
        }
        out.frozenCreditSum = Math.round(frozenSum * 100) / 100
        return json(res, 200, out)
      }
      const a = pool.accounts.find((x) => x.id === b.id)
      if (!a) return json(res, 404, { error: 'no such account' })
      if (b.action === 'delete') {
        a.archived = true
        a.archivedAt = Date.now()
        a.enabled = false
        a.disabledBy = 'archived'
        savePool()
        return json(res, 200, { ok: true, archived: true, id: a.id })
      }
      if (b.action === 'restore') {
        delete a.archived; delete a.archivedAt; delete a.disabledBy
        a.enabled = true; a.failCount = 0; a.cooldownUntil = 0
        savePool()
        return json(res, 200, { ok: true, restored: true, id: a.id })
      }
      if (b.action === 'purge') {
        pool.accounts = pool.accounts.filter((x) => x.id !== b.id)
        savePool()
        return json(res, 200, { ok: true, purged: true, id: a.id })
      }
      if (b.action === 'purgeArchived') {
        const before = pool.accounts.length
        pool.accounts = pool.accounts.filter((x) => !x.archived)
        savePool()
        return json(res, 200, { ok: true, purged: before - pool.accounts.length })
      }
      if (b.action === 'refresh') {
        try { await refreshAccount(a); return json(res, 200, { ok: true, accessLeftH: Math.round((a.accessExpires - Date.now()) / 3600000) }) }
        catch (e) { return json(res, 502, { error: e.message }) }
      }
      if (b.action === 'quota') {
        try { Object.assign(a, await fetchQuota(a)); savePool(); return json(res, 200, { ok: true, ...pubAcc(a) }) }
        catch (e) { return json(res, 502, { error: e.message }) }
      }
      // 手动开/关：关的时候打标记，自动自愈不会再把它重新启用
      if (typeof b.enabled === 'boolean') {
        a.enabled = b.enabled
        if (b.enabled) {
          delete a.disabledBy
          a.failCount = 0
          a.cooldownUntil = 0
        } else {
          a.disabledBy = 'manual'
        }
      }
      savePool()
      return json(res, 200, { ok: true, ...pubAcc(a) })
    }
    // ── 账号导入：直接把 device_token 交给内存 pool，不读也不裸写 accounts.json ──
    // 用它能避免「外部改文件被 savePool 覆盖」以及「每次全量读写导致服务器卡顿」。
    if (p === '/admin/api/account/import' && req.method === 'POST') {
      let raw = ''
      for await (const c of req) raw += c
      let b = {}
      try { b = JSON.parse(raw || '{}') } catch { return json(res, 400, { error: 'bad json' }) }

      const access = b.access || b.device_token || b.token
      if (!access) return json(res, 400, { error: 'missing access' })

      let email = b.email || ''
      let uid = b.uid || ''
      let name = b.name || ''
      try {
        const pl = JSON.parse(Buffer.from(access.split('.')[1], 'base64url').toString('utf8'))
        email = email || pl.email || ''
        uid = uid || pl.uid || pl.user_id || pl.sub || ''
        name = name || pl.name || ''
      } catch {}

      if (!uid && !email) return json(res, 400, { error: 'cannot resolve identity from token' })

      // realm：显式传入优先，否则按 token 里的域字段/邮箱后缀推断，默认国际版
      let realm = String(b.realm || '').toLowerCase()
      if (!REALMS[realm]) {
        let hint = ''
        try {
          const pl = JSON.parse(Buffer.from(access.split('.')[1], 'base64url').toString('utf8'))
          hint = String(pl.iss || pl.aud || pl.domain || '')
        } catch {}
        if (/\.cn\b|qwenwork\.cn|copilot\.tencent/i.test(hint)) realm = 'cn'
        else realm = 'intl'
      }

      const exist = pool.accounts.find((a) => (uid && a.uid === uid) || (email && a.email === email))
      // 注意：这里绝对不能带 quotaExceeded:false。
      // 老账号额度耗尽后导入新号会把它一起「刷成正常」，导致又去调用没积分的号。
      // 只有全新账号才初始化耗尽标记；已有账号保留原状态。
      const patch = {
        realm,
        access,
        refresh: b.refresh || b.refresh_token || (exist && exist.refresh) || null,
        accessExpires: jwtExp(access),
        enabled: true,
        failCount: 0,
        cooldownUntil: 0,
      }
      if (!exist) patch.quotaExceeded = false
      let action = 'update'
      if (exist) {
        Object.assign(exist, patch)
        if (name) exist.name = name
        if (email) exist.email = email
        if (uid) exist.uid = uid
      } else {
        pool.accounts.push({
          id: 'acc-' + randomUUID().slice(0, 8),
          uid, email, name,
          ...patch,
          createdAt: Date.now(),
        })
        action = 'add'
      }
      savePool()
      log('info', '账号导入', { action, email, uid, total: pool.accounts.length })

      // 只刷这一个账号，不惊动全池
      const acc = exist || pool.accounts.find((a) => (uid && a.uid === uid) || (email && a.email === email))
      let quota = null
      if (acc && b.syncQuota !== false) {
        try {
          const q = await fetchQuota(acc)
          Object.assign(acc, q)
          savePool()
          quota = q.quotaRemaining
        } catch (e) {
          log('warn', '导入后查额度失败', { email, err: String(e.message).slice(0, 60) })
        }
      }
      // 导入后自动激活新手礼包（¥28 首月基础版），失败不影响导入
      if (NEWCOMER_AUTO && action === 'add') {
        const acc = pool.accounts.find((x) => (uid && x.uid === uid) || (email && x.email === email))
        // 新手礼只有国内版有这个活动；国际版没有，活动 ID 也不通
        if (acc && realmOf(acc) !== 'cn') {
          log('info', '跳过新手礼（国际版无此活动）', { email })
        } else if (acc) {
          activateNewcomerGift(acc)
            .then((r2) => log(r2.ok ? 'info' : 'warn', '新手礼包自动激活', {
              email: acc.email, ok: r2.ok, status: r2.status || r2.err, steps: r2.steps,
            }))
            .catch(() => {})
        }
      }
      return json(res, 200, { ok: true, action, email, uid, quota, total: pool.accounts.length })
    }

    if (p === '/admin/api/login/start' && req.method === 'POST') {
      const verifier = randomUUID().replace(/-/g, '') + randomUUID().replace(/-/g, '')
      const challenge = createHash('sha256').update(verifier).digest('base64url')
      const nonce = randomUUID()
      const id = randomUUID()
      // 读 body 取 realm（前端「发起授权」时可指定国际版/国内版），默认国际版
      let startRealm = 'intl'
      try {
        let rawS = ''
        for await (const c of req) rawS += c
        const bs = JSON.parse(rawS || '{}')
        const want = String(bs.realm || '').toLowerCase()
        if (REALMS[want]) startRealm = want
      } catch {}
      const rc = REALMS[startRealm]
        // machine_id 不能再按域共享 —— 所有号同一个 machine_id 等于告诉上游
        // “这一堆账号来自同一台机器”。每次登录流程各自生成。
        const machineId = randomUUID()
      // 授权 URL 必须用该域自己的 client_id / redirect_uri，混用会被判 INVALID_DEVICE_FLOW
      const q = new URLSearchParams({
        challenge, challenge_method: 'S256', nonce, machine_id: machineId,
        client_id: rc.oauthClientId, redirect_uri: rc.oauthRedirect,
      })
      loginFlows.set(id, { nonce, verifier, machineId, realm: startRealm, createdAt: Date.now() })
      return json(res, 200, {
        flowId: id,
        realm: startRealm,
        realmLabel: rc.label,
        url: rc.authBase + '/device/selectAccounts?' + q.toString(),
      })
    }
    if (p === '/admin/api/login/poll') {
      let r
      try {
        r = await pollLogin(url.searchParams.get('flowId'))
      } catch (e) {
        log('warn', '登录轮询失败', { err: String((e && e.message) || e).slice(0, 80) })
        r = { status: 'pending' }
      }
      return json(res, 200, r)
    }
    return json(res, 404, { error: 'not found' })
  }

  // ── 鉴权 ──────────────────────────────────────────────
  const given = (req.headers.authorization || '').replace(/^Bearer\s+/i, '')
  const xkey = req.headers['x-api-key'] || ''
  if (p.startsWith('/v1') && given !== API_KEY && xkey !== API_KEY) {
    return json(res, 401, { error: { message: 'invalid api key', type: 'authentication_error', code: 'invalid_api_key' } })
  }

  if (p === '/v1/models') {
    return json(res, 200, {
      object: 'list',
      data: Object.entries(MODELS).map(([id, m]) => ({ id, object: 'model', created: 0, owned_by: 'qwenwork', name: m.label })),
    })
  }

  // ── Anthropic count_tokens（客户端预算用，上游无此接口，本地粗估）──
  if ((p === '/v1/messages/count_tokens' || p === '/api/messages/count_tokens') && req.method === 'POST') {
    let raw = ''
    for await (const c of req.setEncoding('utf8')) raw += c
    let b = {}
    try { b = JSON.parse(raw) } catch { return json(res, 400, { type: 'error', error: { type: 'invalid_request_error', message: 'bad json' } }) }
    let chars = 0
    const walk = (x) => {
      if (x == null) return
      if (typeof x === 'string') { chars += x.length; return }
      if (Array.isArray(x)) { for (const y of x) walk(y); return }
      if (typeof x === 'object') {
        if (typeof x.text === 'string') { walk(x.text); return }
        if (typeof x.content === 'string' || Array.isArray(x.content)) { walk(x.content); return }
        for (const k of Object.keys(x)) if (k !== 'type' && k !== 'cache_control') walk(x[k])
      }
    }
    walk(b.system)
    walk(b.messages)
    walk(b.tools)
    // 经验：中英混排约 3.2 字符/token；再给每条消息 +4 的结构开销
    const nMsgs = Array.isArray(b.messages) ? b.messages.length : 0
    const input = Math.max(1, Math.round(chars / 3.2) + nMsgs * 4)
    return json(res, 200, { input_tokens: input })
  }

  // ── OpenAI chat/completions ───────────────────────────
  if ((p === '/v1/chat/completions' || p === '/v1/completions') && req.method === 'POST') {
    trackInferenceResponse(res)
    const latency = traceInference(res, p, elapsedMs, activeRequests, writeLatency)
    let raw = ''
    for await (const c of req.setEncoding('utf8')) raw += c
    latency.data.bodyReadAtMs = elapsedMs()
    let payload
    try { payload = JSON.parse(raw) } catch { return json(res, 400, { error: { message: 'bad json' } }) }

    const model = String(payload.model || '')
    const mk = MODELS[model] ? model : MODELS_LOWER.get(model.toLowerCase())
    const spec = mk ? MODELS[mk] : null
    if (!spec) return json(res, 400, { error: { message: '未知模型 ' + model + '；可用：' + Object.keys(MODELS).join(', ') } })

    const stream = !!payload.stream
    const explicit = req.headers['x-conversation-id'] || req.headers['x-session-id'] || payload.metadata?.conversation_id || null
    const traceContext = missTrace.input('chat', payload, explicit)
    // 缓存分组必须用「上游模型名」，不能用客户端传来的对外名。
    // deepseek-flash 与 deepseek-v4.1-flash 是同一上游（spec.up 相同），
    // 按对外名分组会把同一份前缀拆成两套基准和两套快照，两边都命中不了
    //（线上 deepseek-flash 长期只有 1.5% 命中就是这个原因）。
    const cm = spec.up
    if (SPLIT_VOLATILE) {
      const sp = splitVolatileSystem(payload.messages)
      if (sp.movedLines) { payload.messages = sp.messages; log('info', '易变指令行已无损后置', { model, lines: sp.movedLines, chars: sp.movedChars }) }
    }
    const normalized = (GATEWAY_MODE === 'passthrough')
      ? { messages: payload.messages, changed: 0 }
      : normalizeUserText(payload.messages)
    if (normalized.changed) payload = { ...payload, messages: normalized.messages }
    const convKey = convKeyOf(payload.messages, cm, explicit)
    const fp = sentFingerprint(payload.messages, cm, payload.tools)
    let effPayload = ensureMaxTokens(payload, spec)
    let got
    try {
      got = await callUpstream({ spec, payload: effPayload, convKey, fp, stream, normalizedUserText: normalized.changed, traceContext, latency, reqRealm })
    } catch (e) {
      recordUsage({ model, account: null, usage: null, ms: elapsedMs(), stream, ok: false, err: e.message })
      return json(res, 502, { error: { message: e.message, type: 'upstream_error' } })
    }
    let { res: up, acc, sess, failText } = got

    if (failText !== undefined) {
      recordUsage({ model, account: acc, usage: null, ms: elapsedMs(), stream, ok: false, err: 'HTTP ' + up.status })
      log('warn', '上游拒绝', { model, status: up.status, body: failText.slice(0, 140) })
      return json(res, up.status, { error: { message: failText.slice(0, 500), type: 'upstream_error' } })
    }

    if (!stream) {
      let j = await up.json().catch(() => null)
      if (!j) return json(res, 502, { error: { message: '上游返回非 JSON' } })

      // 空正文补救：思考型模型 token 被思考链吃满时重试一次
      const msg0 = j.choices?.[0]?.message || {}
      const emptyContent = !String(msg0.content || '').trim()
      const truncated = j.choices?.[0]?.finish_reason === 'length'
      if (emptyContent && THINKING_MODELS.has(spec.up) && truncated) {
        const boosted = Math.max(MIN_MAX_TOKENS * 4, (Number(effPayload.max_tokens) || 0) * 4)
        log('info', '正文为空且被截断，加大预算重试', { model, from: effPayload.max_tokens, to: boosted })
        try {
          const retry = await callUpstream({ spec, payload: { ...effPayload, max_tokens: boosted }, convKey, fp, stream: false, normalizedUserText: normalized.changed, traceContext, latency })
          if (retry.failText === undefined) {
            const j2 = await retry.res.json().catch(() => null)
            if (j2) { j = j2; acc = retry.acc; sess = retry.sess; got = retry }
          }
        } catch (e) { log('warn', '重试失败', { err: String(e.message).slice(0, 60) }) }
      }
      // 仍为空但只有思考内容 → 回填，避免客户端空白
      const msg1 = j.choices?.[0]?.message || {}
      if (!String(msg1.content || '').trim() && String(msg1.reasoning_content || '').trim()) {
        msg1.content = msg1.reasoning_content
        log('info', '正文为空，已回填思考内容', { model })
      }

      if (j.usage) j.usage = normalizeUsage(j.usage)
      const cached = j.usage?.prompt_tokens_details?.cached_tokens ?? null
      markOk(acc)
      recountCache(fp, j.usage?.prompt_tokens || 0, cached, j.usage)
      recordUsage({ model, account: acc, usage: j.usage, ms: elapsedMs(), ok: true, stream: false, upstream: spec.up, cacheDiag: got.cacheDiag, latency })
      j.qwenwork = { cachePolicy: CACHE_POLICY, cacheDiagnostic: got.cacheDiag, mode: spec.mode, upstream: spec.up, session: sess.sessionId, account: acc.email || acc.id, reused: sess.reused, prefix: fp.slice(0, 10), cachedTokens: cached, cacheHitRate: j.usage?.cache_hit_rate ?? null }
      return json(res, 200, j)
    }

    // 流式
    res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-cache', Connection: 'keep-alive', ...cors })
    const outcome = await readGatewayStream(res, got, elapsedMs, model, 'chat', chunk => {
      if (chunk.usage) chunk.usage = normalizeUsage(chunk.usage)
      res.write('data: ' + JSON.stringify(chunk) + '\n\n')
    })
    const nu = normalizeUsage(outcome.usage)
    if (!outcome.clientClosed) {
      const end = outcome.ok ? '[DONE]' : JSON.stringify({ error: { type: 'upstream_error', code: outcome.code, message: 'Upstream stream failed (' + outcome.code + ')' } })
      res.end('data: ' + end + '\n\n')
    }
    if (outcome.ok) markOk(acc)
    recountCache(fp, nu.prompt_tokens, nu.prompt_tokens_details.cached_tokens, nu)
    recordUsage({ model, account: acc, usage: nu, ms: elapsedMs(), ok: outcome.ok, err: outcome.code, ttftMs: outcome.ttft ?? (outcome.ok ? -1 : null), ttfbMs: outcome.ttfb, stream: true, upstream: spec.up, cacheDiag: got.cacheDiag, latency })
    return
  }

  // ── Anthropic /v1/messages ────────────────────────────
  if (p === '/v1/messages' && req.method === 'POST') {
    trackInferenceResponse(res)
    const latency = traceInference(res, p, elapsedMs, activeRequests, writeLatency)
    let raw = ''
    for await (const c of req.setEncoding('utf8')) raw += c
    latency.data.bodyReadAtMs = elapsedMs()
    let body
    try { body = JSON.parse(raw) } catch { return json(res, 400, { type: 'error', error: { type: 'invalid_request_error', message: 'bad json' } }) }

    const model = String(body.model || '')
    const mk = MODELS[model] ? model : MODELS_LOWER.get(model.toLowerCase())
    const spec = mk ? MODELS[mk] : null
    if (!spec) return json(res, 400, { type: 'error', error: { type: 'invalid_request_error', message: '未知模型 ' + model } })

    const msgs = []
    if (body.system) {
      const st = typeof body.system === 'string' ? body.system : Array.isArray(body.system) ? body.system.map((b) => b.text || '').join('') : ''
      if (st) msgs.push({ role: 'system', content: st })
    }
    for (const m of body.messages || []) {
      const c = typeof m.content === 'string' ? m.content
        : Array.isArray(m.content) ? m.content.map((x) => (x.type === 'text' ? x.text : x.type === 'image' ? '[image]' : '')).join('') : String(m.content || '')
      msgs.push({ role: m.role === 'assistant' ? 'assistant' : 'user', content: c })
    }

    const stream = body.stream === true
    const cmA = spec.up
    const traceContext = missTrace.input('anthropic', body, req.headers['x-conversation-id'] || req.headers['x-session-id'] || body.metadata?.conversation_id)
    if (SPLIT_VOLATILE) {
      const sp = splitVolatileSystem(msgs)
      if (sp.movedLines) { msgs.length = 0; for (const m of sp.messages) msgs.push(m); log('info', '易变指令行已无损后置', { model, lines: sp.movedLines, chars: sp.movedChars, proto: 'anthropic' }) }
    }
    const convKey = convKeyOf(msgs, cmA, req.headers['x-conversation-id'] || req.headers['x-session-id'] || body.metadata?.conversation_id || null)
    const fp = sentFingerprint(msgs, cmA)
    const payload = { messages: msgs, max_tokens: body.max_tokens || 4096, ...(body.temperature != null ? { temperature: body.temperature } : {}), ...(body.top_p != null ? { top_p: body.top_p } : {}) }

    let got
    try { got = await callUpstream({ spec, payload, convKey, fp, stream, traceContext, latency, reqRealm }) }
    catch (e) { return json(res, 502, { type: 'error', error: { type: 'api_error', message: e.message } }) }
    let { res: up, acc, sess, failText } = got
    if (failText !== undefined) return json(res, up.status, { type: 'error', error: { type: 'api_error', message: failText.slice(0, 400) } })

    const id = 'msg_' + randomUUID().replace(/-/g, '').slice(0, 20)
    if (!stream) {
      const j = await up.json()
      const u = normalizeUsage(j.usage)
      const text = j.choices?.[0]?.message?.content || ''
      markOk(acc)
      recountCache(fp, u.prompt_tokens, u.prompt_tokens_details.cached_tokens, u)
      recordUsage({ model, account: acc, usage: u, ms: elapsedMs(), ok: true, stream: false, upstream: spec.up, cacheDiag: got.cacheDiag, latency })
      return json(res, 200, {
        id, type: 'message', role: 'assistant', model,
        content: [{ type: 'text', text }],
        stop_reason: 'end_turn', stop_sequence: null,
        usage: anthropicUsage(u),
      })
    }

    res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-cache', Connection: 'keep-alive', ...cors })
    let closed = false
    res.on('close', () => { closed = true })
    const ev = (n, o) => { if (!closed) res.write('event: ' + n + '\ndata: ' + JSON.stringify(o) + '\n\n') }
    ev('message_start', { type: 'message_start', message: { id, type: 'message', role: 'assistant', model, content: [], stop_reason: null, usage: { input_tokens: 0, output_tokens: 0 } } })
    ev('content_block_start', { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } })

    const outcome = await readGatewayStream(res, got, elapsedMs, model, 'messages', chunk => {
      const delta = chunk.choices?.[0]?.delta || {}
      if (delta.content) ev('content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: delta.content } })
      if (delta.reasoning_content) ev('content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'thinking_delta', thinking: delta.reasoning_content } })
    })
    const u = normalizeUsage(outcome.usage)
    if (outcome.ok) {
      markOk(acc)
      ev('content_block_stop', { type: 'content_block_stop', index: 0 })
      ev('message_delta', { type: 'message_delta', delta: { stop_reason: 'end_turn', stop_sequence: null }, usage: anthropicUsage(u) })
      ev('message_stop', { type: 'message_stop' })
    } else if (!outcome.clientClosed) {
      ev('error', { type: 'error', error: { type: 'api_error', message: 'Upstream stream failed (' + outcome.code + ')' } })
    }
    if (!outcome.clientClosed) res.end()
    recountCache(fp, u.prompt_tokens, u.prompt_tokens_details.cached_tokens, u)
    recordUsage({ model, account: acc, usage: u, ms: elapsedMs(), ok: outcome.ok, err: outcome.code, ttftMs: outcome.ttft ?? (outcome.ok ? -1 : null), ttfbMs: outcome.ttfb, stream: true, upstream: spec.up, cacheDiag: got.cacheDiag, latency })
    return
  }

  // ── OpenAI /v1/responses ──────────────────────────────
  if (p === '/v1/responses' && req.method === 'POST') {
    trackInferenceResponse(res)
    const latency = traceInference(res, p, elapsedMs, activeRequests, writeLatency)
    let raw = ''
    for await (const c of req.setEncoding('utf8')) raw += c
    latency.data.bodyReadAtMs = elapsedMs()
    let body
    try { body = JSON.parse(raw) } catch { return json(res, 400, { error: { message: 'bad json' } }) }
    const model = String(body.model || '')
    const mk = MODELS[model] ? model : MODELS_LOWER.get(model.toLowerCase())
    const spec = mk ? MODELS[mk] : null
    if (!spec) return json(res, 400, { error: { message: '未知模型 ' + model } })

    const msgs = []
    if (body.instructions) msgs.push({ role: 'system', content: String(body.instructions) })
    if (typeof body.input === 'string') msgs.push({ role: 'user', content: body.input })
    else if (Array.isArray(body.input)) {
      for (const it of body.input) {
        if (it.role && it.content) {
          const c = typeof it.content === 'string' ? it.content : Array.isArray(it.content) ? it.content.map((x) => x.text || '').join('') : ''
          msgs.push({ role: it.role, content: c })
        } else if (it.text) msgs.push({ role: 'user', content: it.text })
      }
    }
    const cmR = spec.up
    const traceContext = missTrace.input('responses', body, req.headers['x-conversation-id'] || req.headers['x-session-id'] || body.metadata?.conversation_id)
    if (SPLIT_VOLATILE) {
      const sp = splitVolatileSystem(msgs)
      if (sp.movedLines) { msgs.length = 0; for (const m of sp.messages) msgs.push(m); log('info', '易变指令行已无损后置', { model, lines: sp.movedLines, chars: sp.movedChars, proto: 'responses' }) }
    }
    const convKey = convKeyOf(msgs, cmR, req.headers['x-conversation-id'] || req.headers['x-session-id'] || body.metadata?.conversation_id || null)
    let finalMsgs = msgs
    const fp = sentFingerprint(finalMsgs, cmR)
    let got
    try { got = await callUpstream({ spec, payload: { messages: finalMsgs, max_tokens: body.max_output_tokens || 4096 }, convKey, fp, stream: false, traceContext, latency }) }
    catch (e) {
      const code = e.code === 'NO_ACCOUNT' ? 503 : (/熔断/.test(String(e.message)) ? 503 : 502)
      const h = code === 503 ? { 'Retry-After': '20' } : undefined
      return jsonWithHeaders(res, code, { error: { type: 'api_error', message: e.message } }, h)
    }
    const { res: up, acc, failText } = got
    if (failText !== undefined) return json(res, 502, { error: { message: failText.slice(0, 300) } })
    const j = await up.json()
    const u = normalizeUsage(j.usage)
    const text = j.choices?.[0]?.message?.content || ''
    markOk(acc)
    recountCache(fp, u.prompt_tokens, u.prompt_tokens_details.cached_tokens, u)
    recordUsage({ model, account: acc, usage: u, ms: elapsedMs(), ok: true, stream: false, upstream: spec.up, cacheDiag: got.cacheDiag, latency })
    return json(res, 200, {
      id: 'resp_' + randomUUID().replace(/-/g, '').slice(0, 20),
      object: 'response', created_at: Math.floor(Date.now() / 1000), model, status: 'completed',
      output: [{ type: 'message', id: 'msg_' + randomUUID().replace(/-/g, '').slice(0, 16), role: 'assistant', status: 'completed', content: [{ type: 'output_text', text }] }],
      usage: { input_tokens: u.prompt_tokens, output_tokens: u.completion_tokens, total_tokens: u.total_tokens, ...(u.cache_usage_known && u.cache_usage_valid ? { input_tokens_details: { cached_tokens: u.prompt_tokens_details.cached_tokens } } : {}) },
    })
  }

  json(res, 404, { error: { message: 'not found', path: p } })
})

// ── device flow（加账号）─────────────────────────────────
const loginFlows = new Map()
// ── 上游会话清理 ────────────────────────────────────────────
// dropSession 只删本地记录，上游 chat-session 会无限累积。
// 会话堆多了上游会把这个号判成异常（额度被冻结的根因之一）。
// 实测可用接口：DELETE /api/chat-sessions/{id}
// 每 90 分钟自动清一次上游会话
const SESSION_SWEEP_MS = Number(process.env.QW_SESSION_SWEEP_MS || 90 * 60 * 1000)
const SESSION_KEEP_MS = Number(process.env.QW_SESSION_KEEP_MS || 2 * 3600 * 1000)

async function purgeUpstreamSessions(account, opts = {}) {
  const keepMs = Number(opts.keepMs ?? SESSION_KEEP_MS)
  const dryRun = opts.dryRun === true
  const base = realmCfg(account).apiBase
  const h = clientHeaders({ Authorization: 'Bearer ' + account.access }, account)

  // 拉全量（limit 上限 100，total 在响应里）
  const all = []
  let offset = 0
  for (let page = 0; page < 20; page++) {
    let r
    try {
      r = await fetch(base + '/api/chat-sessions?limit=50&offset=' + offset, { headers: h })
    } catch (e) {
      return { ok: false, err: '列表请求失败 ' + String((e && e.message) || e).slice(0, 60), deleted: 0 }
    }
    if (!r.ok) return { ok: false, err: '列表 HTTP ' + r.status, deleted: 0 }
    const j = await r.json().catch(() => null)
    const items = (j && j.items) || []
    all.push(...items)
    const total = Number((j && j.total) || 0)
    offset += items.length
    if (!items.length || offset >= total) break
    await new Promise((s2) => setTimeout(s2, 300))
  }

  // 内存里正在用的会话不能删
  const live = new Set()
  for (const [sid, v] of sessions) {
    if (v && v.account === account.id) live.add(sid)
  }

  const now = Date.now()
  const toDelete = []
  for (const it of all) {
    const sid = it.id || it.session_id
    if (!sid || live.has(sid)) continue
    const upd = Date.parse(it.updated_at || it.created_at || 0) || 0
    if (!upd) continue
    if (now - upd < keepMs) continue
    toDelete.push(sid)
  }

  let ok = 0, fail = 0
  if (!dryRun) {
    for (const sid of toDelete) {
      try {
        const dr = await fetch(base + '/api/chat-sessions/' + encodeURIComponent(sid), {
          method: 'DELETE', headers: h,
        })
        if (dr.ok) ok++
        else fail++
      } catch { fail++ }
      await new Promise((s2) => setTimeout(s2, 120))
    }
  }

  return {
    ok: true, total: all.length, kept: all.length - toDelete.length,
    candidates: toDelete.length, deleted: ok, failed: fail, dryRun,
  }
}

async function sweepAllSessions(opts = {}) {
  const out = []
  for (const a of pool.accounts) {
    if (!a.access || a.enabled === false) continue
    try {
      const r = await purgeUpstreamSessions(a, opts)
      out.push({ email: a.email, ...r })
      if (r.deleted > 0) {
        log('info', '清理上游会话', {
          account: a.email, total: r.total, kept: r.kept, deleted: r.deleted, failed: r.failed,
        })
      }
    } catch (e) {
      out.push({ email: a.email, ok: false, err: String((e && e.message) || e).slice(0, 80) })
    }
  }
  return out
}

// 定时清扫：启动 5 分钟后跑一次，之后每 SESSION_SWEEP_MS 一次
setTimeout(() => {
  sweepAllSessions().catch(() => {})
}, 2 * 60 * 1000).unref()
setInterval(() => {
  sweepAllSessions().catch(() => {})
}, SESSION_SWEEP_MS).unref()

async function pollLogin(flowId) {
  const f = loginFlows.get(flowId)
  if (!f) return { status: 'expired' }
  if (Date.now() - f.createdAt > 15 * 60 * 1000) { loginFlows.delete(flowId); return { status: 'expired' } }
  const q = new URLSearchParams({ nonce: f.nonce, verifier: f.verifier, challenge_method: 'S256' })
  // 该 flow 属于哪个域，poll 就必须打哪个域（国际版 .ai / 国内版 .cn）
  const fRealm = REALMS[f.realm] ? f.realm : 'intl'
  // 上游 TLS 偶发断连（UND_ERR_SOCKET / other side closed）不能冒泡，
  // 否则未处理 rejection 会把整个网关带走。网络错误一律当 pending，下轮再试。
  let r
  try {
    r = await fetch(REALMS[fRealm].authBase + '/api/v1/deviceToken/poll?' + q.toString(),
      { headers: clientHeaders({}, { realm: fRealm }) })
  } catch (e) {
    log('warn', '设备授权轮询网络异常，下轮重试', {
      realm: fRealm, err: String((e && e.message) || e).slice(0, 80),
    })
    return { status: 'pending' }
  }
  if (r.status === 404) return { status: 'pending' }
  const j = await r.json().catch(() => null)
  const access = j?.device_token ?? j?.token ?? j?.access_token
  if (!access) return { status: 'pending' }
  let email = '', uid = '', name = ''
  try {
    const pl = JSON.parse(Buffer.from(access.split('.')[1], 'base64url').toString('utf8'))
    email = pl.email || ''; uid = pl.uid || pl.user_id || pl.sub || ''; name = pl.name || ''
  } catch {}
  const exist = pool.accounts.find((a) => (uid && a.uid === uid) || (email && a.email === email))
  if (exist) Object.assign(exist, { realm: fRealm, access, refresh: j.refresh_token, accessExpires: jwtExp(access), enabled: true, failCount: 0, cooldownUntil: 0, quotaExceeded: false })
  else pool.accounts.push({ id: 'acc-' + randomUUID().slice(0, 8), realm: fRealm, uid, email, name, access, refresh: j.refresh_token, accessExpires: jwtExp(access), enabled: true, failCount: 0, cooldownUntil: 0, createdAt: Date.now() })
  savePool()
  loginFlows.delete(flowId)
  refreshAllQuotas().catch(() => {})
  log('info', '账号登录成功', { email, realm: fRealm, total: pool.accounts.length })
  return { status: 'ok', email, uid, realm: fRealm, accounts: pool.accounts.length }
}

// ── 全局兜底：一个瞬时网络抖动不该带走整个网关 ──
// 没这两个 handler 时，任何漏网的 promise rejection 都会让 node 直接退出，
// 现场表现就是「网关突然不响应」，日志里只剩一条 fetch failed。
process.on('unhandledRejection', (reason) => {
  try {
    log('warn', '未处理的 Promise 异常（已忽略，进程继续）', {
      err: String((reason && reason.message) || reason).slice(0, 200),
    })
  } catch {}
})
process.on('uncaughtException', (err) => {
  try {
    log('warn', '未捕获异常（已忽略，进程继续）', {
      err: String((err && err.message) || err).slice(0, 200),
      where: String((err && err.stack) || '').split('\n').slice(0, 3).join(' | ').slice(0, 200),
    })
  } catch {}
})

const listenOptions = process.env.LISTEN_PID === String(process.pid) && process.env.LISTEN_FDS === '1' && process.env.LISTEN_FDNAMES === 'qw-http'
  ? { fd: 3 } : { port: PORT, host: process.env.QW_BIND || '0.0.0.0' }
server.listen(listenOptions, () => {
  log('info', '网关启动 v6-cache-safe', { port: PORT, accounts: pool.accounts.length, models: Object.keys(MODELS).length })
})

// Drain in-flight requests and persist metrics on subsequent deployments.
let stopping = false
process.on('SIGTERM', () => {
  if (stopping) return
  stopping = true
  const flush = () => { writeJson(F.stats, stats); writeJson(F.cache, cacheBook) }
  flush()
  server.close(() => { flush(); process.exit(0) })
  server.closeIdleConnections?.()
  setTimeout(() => { flush(); process.exit(0) }, 85000).unref()
})

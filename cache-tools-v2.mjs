import { createHash, randomUUID } from 'node:crypto'
import fs from 'node:fs'
import { canonicalJSON, toolSignature, toolChanges } from './tools-cache.mjs'

// Temporary, opt-in instruction dump for diffing. Off unless QW_SYS_DUMP=1.
// Read at call time, not module load: a service restart must not be required.
function dumpInstruction(text) {
  if (process.env.QW_SYS_DUMP !== '1' || !text) return null
  try {
    const dir = process.env.QW_DIR || '/opt/qw'
    const file = `${dir}/sys-dump-${Date.now()}.txt`
    fs.writeFileSync(file, text)
    const files = fs.readdirSync(dir).filter((f) => f.startsWith('sys-dump-')).sort()
    for (const old of files.slice(0, Math.max(0, files.length - 3))) fs.unlinkSync(`${dir}/${old}`)
    return file.split('/').pop()
  } catch (e) {
    return 'ERR:' + String(e.message).slice(0, 60)
  }
}

// No prompt rewriting, fuzzy equality, snapshot text, or inferred token counts.
export const CACHE_POLICY = 'stable-tools-v2'
const hash = (s) => createHash('sha256').update(s).digest('hex')
const wire = (v) => JSON.stringify(v) ?? 'null'
const systemRole = (m) => m?.role === 'system' || m?.role === 'developer'

function singletonText(content) {
  if (!Array.isArray(content) || content.length !== 1) return null
  const block = content[0]
  return block?.type === 'text' && typeof block.text === 'string' && Object.keys(block).length === 2
    ? block.text : null
}

export function normalizeUserText(messages) {
  let result = messages
  let changed = 0
  if (Array.isArray(messages)) {
    for (const [i, message] of messages.entries()) {
      if (message?.role !== 'user' || !Array.isArray(message.content) ||
          !Object.keys(message).every(key => ['role', 'content', 'name'].includes(key))) continue
      const text = singletonText(message.content)
      if (!text) continue
      if (!changed) result = messages.slice()
      result[i] = { ...message, content: text }
      changed++
    }
  }
  return { messages: result, changed }
}

function affinityContent(content) {
  if (content == null) return ''
  if (typeof content === 'string') return content
  const text = singletonText(content)
  if (text != null) return text
  return ['structured', hash(wire(canonicalJSON(content)))]
}

export function conversationKey(messages, model, explicit) {
  if (explicit != null && String(explicit).trim()) {
    return hash(wire([model, 'explicit', String(explicit).trim()])).slice(0, 32)
  }
  // Routing affinity only. Anchor on the head of the instruction message, never
  // the whole text: a per-turn tail (timestamp/counter) would otherwise mint a
  // new key every turn and scatter the observer's own comparison history.
  const arr = Array.isArray(messages) ? messages : []
  const system = affinityContent(arr.find(systemRole)?.content)
  const sysHead = typeof system === 'string' ? system.slice(0, 512) : system
  const firstUser = affinityContent(arr.find((m) => m?.role === 'user')?.content)
  return hash(wire([model, 'derived', sysHead, firstUser])).slice(0, 32)
}
const SEG = 2048
function segments(text) {
  const out = []
  for (let i = 0; i < text.length; i += SEG) out.push(hash(text.slice(i, i + SEG)).slice(0, 8))
  return out
}
/** Length and per-segment hashes only — never the instruction text itself. */
export function instructionShape(messages) {
  const arr = Array.isArray(messages) ? messages : []
  const sys = arr.find(systemRole)
  const text = typeof sys?.content === 'string' ? sys.content : ''
  return { len: text.length, segs: segments(text), n: arr.length }
}
export function firstDiffOffset(a, b) {
  if (!a || !b || a.len !== b.len || a.segs.length !== b.segs.length) return null
  for (let i = 0; i < a.segs.length; i++) {
    if (a.segs[i] !== b.segs[i]) return i * SEG
  }
  return a.len
}
export function requestFingerprint(messages, model, tools) {
  return hash(wire([model, tools ?? null, messages ?? null]))
}
const count = (v) => typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : 0
const normalized = new WeakSet()

// Deprecated: relocating instruction lines into user messages changes authority.
// Retained as a no-op export for callers of the old module; no text is moved.
export function splitVolatileSystem(messages) {
  return { messages, movedChars: 0, movedLines: 0 }
}
export function normalizeUsage(u) {
  if (u && typeof u === 'object' && normalized.has(u)) return u
  u = u && typeof u === 'object' ? u : {}
  const d = u.prompt_tokens_details || u.input_tokens_details || {}
  const cachedValue = d.cached_tokens ?? u.prompt_cache_hit_tokens ?? u.cached_tokens ?? u.cache_read_input_tokens
  const cached = count(cachedValue)
  const created = count(u.cache_creation_input_tokens)
  const anthropic = u.prompt_tokens == null && u.input_tokens != null &&
    (u.cache_read_input_tokens != null || u.cache_creation_input_tokens != null)
  const prompt = count(u.prompt_tokens ?? u.input_tokens) + (anthropic ? cached + created : 0)
  const completion = count(u.completion_tokens ?? u.output_tokens)
  const known = cachedValue != null
  const values = [u.prompt_tokens, u.input_tokens, u.completion_tokens, u.output_tokens, u.total_tokens, u.cache_creation_input_tokens, d.cached_tokens, u.prompt_cache_hit_tokens, u.cached_tokens, u.cache_read_input_tokens].filter(v => v != null)
  const aliases = [d.cached_tokens, u.prompt_cache_hit_tokens, u.cached_tokens, u.cache_read_input_tokens].filter(v => v != null)
  const valid = values.every(v => typeof v === 'number' && Number.isFinite(v) && v >= 0) &&
    aliases.every(v => v === cachedValue) && (!known || (cached + created <= prompt && (u.prompt_tokens != null || u.input_tokens != null)))
  const result = {
    ...u, prompt_tokens: prompt, completion_tokens: completion,
    total_tokens: count(u.total_tokens ?? (prompt + completion)),
    prompt_tokens_details: { ...d, cached_tokens: cached },
    prompt_cache_hit_tokens: cached, prompt_cache_miss_tokens: Math.max(0, prompt - cached),
    cached_tokens: cached, cache_read_input_tokens: cached, cache_creation_input_tokens: created,
    cache_usage_known: known,
    cache_usage_valid: valid,
    cache_hit_rate: known && valid && prompt > 0 ? Number((cached / prompt).toFixed(4)) : null,
  }
  if (!known || !valid) {
    delete result.prompt_tokens_details.cached_tokens
    delete result.prompt_cache_hit_tokens; delete result.prompt_cache_miss_tokens
    delete result.cached_tokens; delete result.cache_read_input_tokens; delete result.cache_creation_input_tokens
  }
  normalized.add(result)
  return result
}
export function anthropicUsage(u) {
  const n = normalizeUsage(u)
  return {
    input_tokens: Math.max(0, n.prompt_tokens - (n.cache_read_input_tokens || 0) - (n.cache_creation_input_tokens || 0)),
    output_tokens: n.completion_tokens,
    ...(n.cache_usage_known && n.cache_usage_valid ? {
      cache_read_input_tokens: n.cache_read_input_tokens,
      cache_creation_input_tokens: n.cache_creation_input_tokens,
    } : {}),
  }
}

export class PrefixObserver {
  constructor({ maxSessions = 256, ttlMs = 2 * 3600000, maxBytes = 16 * 1024 * 1024 } = {}) {
    this.sessions = new Map(); this.maxSessions = maxSessions; this.ttlMs = ttlMs
    this.maxBytes = maxBytes; this.bytes = 0; this.events = []
  }
  begin({ messages, model, conversation, tools, routeHints }) {
    const now = Date.now()
    for (const [k, s] of this.sessions) {
      if (now - s.at > this.ttlMs) { this.sessions.delete(k); this.bytes -= s.bytes }
    }
    const arr = Array.isArray(messages) ? messages : []
    const sysMsg = arr.find(systemRole)
    const sysDump = typeof sysMsg?.content === 'string' ? dumpInstruction(sysMsg.content) : null
    const sigs = arr.map((m) => ({ h: hash(wire(m)), role: String(m?.role || ''), bytes: Buffer.byteLength(wire(m)) }))
    const toolHash = hash(wire(tools ?? null)), routeHash = hash(wire(routeHints ?? null))
    const signature = toolSignature(tools)
    const toolParts = signature.parts
    const key = wire([model, conversation])
    const prev = this.sessions.get(key)
    // Another client is not the previous turn. Hash-only surface comparisons
    // may explain serialization, but never diagnose that client's conversation.
    let toolPrev = prev
    let toolsBasis = prev ? 'same-affinity' : 'none'
    if (!toolPrev && toolParts.length) {
      for (const rec of this.sessions.values()) {
        if (rec.model === model && rec.signature.surface === signature.surface && (!toolPrev || rec.at > toolPrev.at)) {
          toolPrev = rec; toolsBasis = 'same-tool-names-only'
        }
      }
    }
    const changes = toolChanges(toolPrev?.signature, signature)
    const basis = prev ? 'same-conversation' : 'none'
    let common = 0
    if (prev) while (common < Math.min(sigs.length, prev.sigs.length) && sigs[common].h === prev.sigs[common].h) common++
    let reason = 'first-observation'
    if (prev) {
      if (prev.toolHash !== toolHash) reason = 'tools-changed'
      else if (prev.routeHash !== routeHash) reason = 'routing-hint-changed'
      else if (sigs.length < prev.sigs.length) reason = 'history-shortened'
      else if (common === prev.sigs.length) reason = sigs.length === prev.sigs.length ? 'identical-request' : 'append-only'
      else if (['system', 'developer'].includes(sigs[common]?.role) || ['system', 'developer'].includes(prev.sigs[common]?.role)) reason = 'instruction-changed'
      else reason = 'message-changed'
    }
    const digest = requestFingerprint(messages, model, tools)
    const diag = {
      requestId: randomUUID(), policy: CACHE_POLICY, model, conversation: String(conversation).slice(0, 12),
      basis, reason, comparison: 'previous-arrival-not-cache-guarantee', messages: sigs.length,
      previousMessages: prev?.sigs.length ?? null, exactPrefixMessages: common,
      exactPrefixBytes: sigs.slice(0, common).reduce((n, s) => n + s.bytes, 0),
      firstChangedIndex: prev && common < Math.min(sigs.length, prev.sigs.length) ? common : null,
      inputDigest: digest, outputDigest: digest, payloadUnchanged: true,
      toolsHash: toolHash, observedAt: new Date(now).toISOString(),
      toolCount: toolParts.length,
      toolsBasis,
      toolsChanged: changes.slice(0, 12).map(c=>c.name),
      toolFieldChanges: changes.slice(0, 12),
      toolsChangeKind: !toolPrev ? 'unobserved' : toolPrev.signature.raw === signature.raw ? 'unchanged'
        : toolPrev.signature.canonical === signature.canonical ? 'object-key-order-only'
        : changes.length ? 'definition-changed' : 'list-order-or-controls-changed',
      ...(sysDump ? { sysDump } : {}),
    }
    const rec = { model, sigs, toolHash, signature, routeHash, at: now }
    rec.bytes = Buffer.byteLength(JSON.stringify(rec))
    if (prev) { this.sessions.delete(key); this.bytes -= prev.bytes }
    if (rec.bytes <= this.maxBytes) { this.sessions.set(key, rec); this.bytes += rec.bytes }
    while (this.sessions.size > this.maxSessions || this.bytes > this.maxBytes) {
      const k = this.sessions.keys().next().value, s = this.sessions.get(k)
      this.sessions.delete(k); this.bytes -= s.bytes
    }
    return diag
  }
  finish(diag, rawUsage) {
    const u = normalizeUsage(rawUsage)
    const item = { ...diag, t: new Date().toISOString(), prompt: u.prompt_tokens,
      cached: u.cache_usage_known && u.cache_usage_valid ? u.cached_tokens : null,
      hitRate: u.cache_hit_rate, usageKnown: u.cache_usage_known, usageValid: u.cache_usage_valid }
    if (u.cache_usage_known && u.cached_tokens === 0 && ['identical-request', 'append-only'].includes(diag.reason)) {
      item.upstreamNote = 'stable-request-with-zero-reported-hit; expiry/routing/threshold unproven'
    }
    this.events.push(item); if (this.events.length > 200) this.events.shift()
    return item
  }
  summary() {
    return { policy: CACHE_POLICY, rewrites: false, toolSerialization: 'stable-json-keys-and-function-name', storedPromptText: false,
      observerSessions: this.sessions.size, observerBytes: this.bytes,
      tokenSource: 'upstream-usage-only', events: this.events.slice(-50).reverse() }
  }
}

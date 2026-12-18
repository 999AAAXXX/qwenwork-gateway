import { createHash } from 'node:crypto'
import * as fs from 'node:fs/promises'
import path from 'node:path'

const WINDOW = 16384
const BLOCK = 512
const MESSAGES = 6
const roles = new Set(['system', 'developer', 'user', 'assistant', 'tool', 'function'])
const digest = text => createHash('sha256').update(text, 'utf16le').digest('hex').slice(0, 24)
const volatile = /\b(?:\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\b/gi

function shape(message) {
  const role = roles.has(message?.role) ? message.role : 'other'
  const content = message?.content
  let text = content
  let form = 'string'
  let size, layout
  if (typeof content !== 'string') {
    if (Array.isArray(content) && content.length <= 64 && content.every(v => typeof v?.text === 'string')) {
      text = ''
      size = 0
      const lengths = []
      for (const item of content) {
        if (text.length < WINDOW) text += item.text.slice(0, WINDOW - text.length)
        size += item.text.length
        lengths.push(item.text.length)
      }
      form = 'text-blocks'
      layout = digest(lengths.join(','))
    } else {
      return { role, form: Array.isArray(content) ? 'blocks' : 'other', size: Array.isArray(content) ? content.length : null }
    }
  }
  const chunks = []
  for (let i = 0; i < Math.min(WINDOW, text.length); i += BLOCK) {
    const block = text.slice(i, i + BLOCK)
    const hash = digest(block)
    const masked = block.replace(volatile, '\u0000')
    chunks.push([hash, masked === block ? null : digest(masked)])
  }
  return { role, form, size: size ?? text.length, chunks, layout }
}

function snapshot(messages) {
  return messages.slice(0, MESSAGES).map(shape)
}

function difference(previous, current) {
  if (!previous) return { state: 'first' }
  let limited = false
  for (let index = 0; index < Math.min(previous.length, current.length); index++) {
    const a = previous[index], b = current[index]
    const base = { index, role: b.role, form: b.form, earlierLimited: limited }
    if (a.role !== b.role || a.form !== b.form) return { ...base, state: 'shape', previousForm: a.form, previousRole: a.role }
    if (!a.chunks || !b.chunks) {
      if (a.size !== b.size) return { ...base, state: 'structured-size' }
      limited = true
      continue
    }
    const size = { previousLength: a.size, length: b.size }
    for (let i = 0; i < Math.min(a.chunks.length, b.chunks.length); i++) {
      if (a.chunks[i][0] !== b.chunks[i][0]) {
        return { ...base, ...size, state: 'text', offset: i * BLOCK,
          clockOrUuidOnlyInBlock: !!a.chunks[i][1] && a.chunks[i][1] === b.chunks[i][1] }
      }
    }
    if (a.size !== b.size) {
      return { ...base, ...size, state: 'length', offset: Math.min(WINDOW, a.size, b.size) }
    }
    if (a.layout !== b.layout) return { ...base, state: 'block-layout' }
    if (a.size > WINDOW || a.form !== 'string') limited = true
  }
  return { state: current.length === previous.length ? 'same-inspected' :
    current.length > previous.length ? 'more-inspected' : 'fewer-inspected', limited }
}

export function createTraceWriter(dir) {
  const file = path.join(dir, 'cache-miss-diagnostic.jsonl')
  const limit = 16 * 1024 * 1024
  let queue = [], busy = false, timer = null, dropped = 0, lastWarning = 0
  function schedule() {
    if (busy || timer || !queue.length) return
    timer = setTimeout(drain, 150)
    timer.unref()
  }
  async function drain() {
    timer = null
    busy = true
    const batch = queue
    queue = []
    try {
      if (dropped) batch[0].droppedBefore = dropped
      const lines = batch.map(row => JSON.stringify(row) + '\n').join('')
      const stat = await fs.stat(file).catch(e => { if (e.code !== 'ENOENT') throw e })
      if (stat && stat.size + Buffer.byteLength(lines) > limit) await fs.rename(file, file + '.1')
      await fs.appendFile(file, lines, { mode: 0o600 })
      dropped -= batch[0].droppedBefore || 0
    } catch {
      dropped += batch.length
      if (Date.now() - lastWarning > 60000) {
        console.error('cache-miss diagnostic write failed')
        lastWarning = Date.now()
      }
    } finally {
      busy = false
      schedule()
    }
  }
  return row => {
    if (queue.length >= 256) { dropped++; return }
    queue.push(row)
    schedule()
  }
}

export class CacheMissTrace {
  constructor(write) {
    this.write = write
    this.previous = new Map()
    this.pending = new WeakMap()
  }
  input(protocol, body, explicit) {
    try {
      const source = protocol === 'responses' ? body.input : body.messages
      const system = protocol === 'responses' ? body.instructions : protocol === 'anthropic' ? body.system : null
      const messages = system == null ? [] : [{ role: 'system', content: system }]
      if (Array.isArray(source)) messages.push(...source.slice(0, MESSAGES))
      else if (typeof source === 'string') messages.push({ role: 'user', content: source })
      return { protocol, keySource: explicit != null && String(explicit).trim() ? 'explicit' : 'derived',
        input: snapshot(messages) }
    } catch { return null }
  }
  sent(context, diag, key, messages, account, session) {
    if (!context) return
    try {
      if (!context.record) {
        const now = Date.now()
        const previous = this.previous.get(key)
        const prev = previous && now - previous.at < 30 * 60000 ? previous : null
        const output = snapshot(messages)
        const row = { version: 1, protocol: context.protocol, keySource: context.keySource,
          model: diag.model, previousRequestId: prev?.id ?? null,
          previousPendingAtSend: prev ? !prev.done : null, gapMs: prev ? now - prev.at : null,
          input: prev && prev.protocol !== context.protocol ? { state: 'protocol-switch' } : difference(prev?.input, context.input),
          output: difference(prev?.output, output), anchorFirst: typeof messages[0]?.content === 'string' &&
            messages[0].content.startsWith('QW-CACHE-ANCHOR-V'), sends: 0 }
        const state = { id: diag.requestId, protocol: context.protocol, input: context.input, output, at: now, done: false }
        context.record = { row, state, previousAccount: prev?.account, previousSession: prev?.session }
        this.previous.delete(key)
        this.previous.set(key, state)
        if (this.previous.size > 256) this.previous.delete(this.previous.keys().next().value)
      }
      const record = context.record
      record.state.id = diag.requestId
      record.state.account = account
      record.state.session = session
      record.row.sends++
      record.row.accountChanged = record.previousAccount == null ? null : record.previousAccount !== account
      record.row.sessionChanged = record.previousSession == null ? null : record.previousSession !== session
      this.pending.set(diag, record)
    } catch { /* Diagnostics are best effort. */ }
  }
  finish(diag, event, ok) {
    const record = this.pending.get(diag)
    if (!record) return
    try {
      this.pending.delete(diag)
      record.state.done = true
      const valid = !!ok && event.usageKnown && event.usageValid && Number.isSafeInteger(event.prompt) &&
        Number.isSafeInteger(event.cached) && event.cached >= 0 && event.cached <= event.prompt
      this.write({ ...record.row, t: event.t, requestId: diag.requestId, ok: !!ok,
        reason: diag.reason, firstChangedIndex: diag.firstChangedIndex, exactPrefixBytes: diag.exactPrefixBytes,
        normalizedUserText: diag.normalizedUserText, toolsChangeKind: diag.toolsChangeKind,
        toolsFrozen: !!diag.toolFreeze?.frozen, prompt: valid ? event.prompt : null, cached: valid ? event.cached : null })
    } catch { /* A missing diagnostic must not affect a response. */ }
  }
}

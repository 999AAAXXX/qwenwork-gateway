import { AsyncLocalStorage } from 'node:async_hooks'
import { randomUUID } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { appendFile } from 'node:fs/promises'
import { monitorEventLoopDelay } from 'node:perf_hooks'

// A pooled socket may send headers outside the fetch call's async context.
const sending = new AsyncLocalStorage()
const flights = new WeakMap()
channel('undici:request:create').subscribe(({ request }) => {
  const flight = sending.getStore()
  if (flight) flights.set(request, flight)
})
for (const [event, field] of [
  ['undici:client:sendHeaders', 'socketWriteAtMs'],
  ['undici:request:bodySent', 'uploadedAtMs'],
  ['undici:request:headers', 'headersAtMs'],
]) {
  channel(event).subscribe(({ request }) => {
    const flight = flights.get(request)
    if (flight) flight.row[field] ??= flight.now()
  })
}

// Open per batch so logrotate can rename and compress without a reopen signal.
export function latencyWriter(file) {
  let pending = [], writing = false, dropped = 0
  async function flush() {
    if (writing || !pending.length) return
    writing = true
    const batch = pending
    pending = []
    try {
      await appendFile(file, batch.join(''), { mode: 0o600 })
    } catch {
      dropped += batch.length
    } finally {
      writing = false
    }
  }
  setInterval(flush, 250).unref()
  setInterval(() => {
    if (dropped) console.warn('[latency] lost sample rows:', dropped)
    dropped = 0
  }, 60000).unref()
  return row => {
    if (pending.length < 512) pending.push(JSON.stringify(row) + '\n')
    else dropped++
  }
}

export function sampleProcess(write, active) {
  const delay = monitorEventLoopDelay({ resolution: 50 })
  delay.enable()
  let cpu = process.cpuUsage()
  let start = performance.now()
  setInterval(() => {
    const next = process.cpuUsage()
    const end = performance.now()
    const usedMicros = next.user + next.system - cpu.user - cpu.system
    write({ t: new Date().toISOString(), kind: 'process', active: active(),
      cpuOneCorePct: Math.round(usedMicros / ((end - start) * 10)),
      rssMiB: Math.round(process.memoryUsage.rss() / 1048576),
      loopMaxExtraMs: Math.max(0, Math.round(delay.max / 1e6) - 50) })
    cpu = next
    start = end
    delay.reset()
  }, 60000).unref()
}

export function traceInference(res, route, now, active, write, random = Math.random) {
  const data = { id: randomUUID(), route, activeAtStart: active, attempts: [], sends: 0, sessions: 0 }
  res.setHeader('X-Gateway-Request-Id', data.id)
  let ended = false
  function finish() {
    if (ended) return
    ended = true
    res.off('close', finish)
    res.off('finish', finish)
    const totalMs = now()
    const closed = !res.writableFinished
    const failed = closed || res.statusCode >= 400 || data.streamOk === false
    const slow = totalMs >= 15000 || data.firstFrameAtMs >= 8000 || data.firstTextAtMs >= 8000
    const retried = data.sends > 1 || data.sessions > 1
    if (!failed && !slow && !retried && random() >= 0.1) return
    write({ t: new Date().toISOString(), kind: 'request', ...data, totalMs, status: res.statusCode, closed,
      reason: failed ? 'failure' : slow ? 'slow' : retried ? 'retry' : 'baseline' })
  }
  res.once('finish', finish)
  res.once('close', finish)
  return {
    data,
    async session(get) {
      data.sessions++
      const start = now()
      try { return await get() }
      finally { data.sessionMs = (data.sessionMs || 0) + now() - start }
    },
    async send(get) {
      data.sends++
      const row = { sendAtMs: now() }
      // Preserve the first attempts and the latest one under repeated retries.
      if (data.attempts.length === 8) data.attempts.pop()
      data.attempts.push(row)
      try {
        const response = await sending.run({ row, now }, get)
        row.status = response.status
        row.fetchResolvedAtMs = now()
        return response
      } catch (error) {
        row.failedAtMs = now()
        throw error
      }
    },
    frame(type, at) {
      data.firstFrameAtMs ??= at
      if (type === 'text') data.firstTextAtMs ??= at
      if (type === 'reasoning') data.firstReasoningAtMs ??= at
      if (type === 'tool') data.firstToolAtMs ??= at
    },
    usage(u) {
      if (!u) return
      const numeric = n => Number.isSafeInteger(n) && n >= 0 ? n : null
      data.promptTokens = numeric(u.prompt_tokens)
      data.outputTokens = numeric(u.completion_tokens)
      data.reasoningTokens = numeric(u.completion_tokens_details?.reasoning_tokens)
      data.cachedTokens = u.cache_usage_known && u.cache_usage_valid ? numeric(u.prompt_tokens_details?.cached_tokens) : null
    },
  }
}

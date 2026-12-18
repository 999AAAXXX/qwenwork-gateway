const networkErrors = new Set(['ECONNRESET', 'ETIMEDOUT', 'EPIPE', 'UND_ERR_SOCKET', 'UND_ERR_BODY_TIMEOUT'])
const temporaryErrors = new Set(['server_error', 'internal_server_error', 'service_unavailable', 'overloaded_error'])

function errorCode(value) {
  const code = value?.code ?? value?.type
  return typeof code === 'string' && /^[a-z][a-z0-9_.-]{0,63}$/i.test(code) ? code : 'upstream_error'
}

async function* events(body, signal, ping) {
  const reader = body.getReader()
  const cancel = () => { reader.cancel().catch(() => {}) }
  signal.addEventListener('abort', cancel, { once: true })
  const decoder = new TextDecoder()
  let buf = '', parts = [], name = '', size = 0, ended = false
  try {
    while (!signal.aborted) {
      const { value, done } = await reader.read()
      ended = done
      buf += done ? decoder.decode() + '\n\n' : decoder.decode(value, { stream: true })
      let pos
      while ((pos = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, pos).replace(/\r$/, '')
        buf = buf.slice(pos + 1)
        if (line === '') {
          if (parts.length || name === 'error') yield { data: parts.join('\n'), name }
          parts = []; name = ''; size = 0
        } else if (line.startsWith(':')) {
          ping?.()
        } else if (line.startsWith('data:')) {
          size += line.length
          if (size > 16 * 1024 * 1024) throw Error('oversized event')
          parts.push(line.slice(5).replace(/^ /, ''))
        } else if (line.startsWith('event:')) {
          name = line.slice(6).trim()
        }
      }
      if (buf.length > 16 * 1024 * 1024) throw Error('oversized line')
      if (done) break
    }
  } finally {
    signal.removeEventListener('abort', cancel)
    if (!ended) cancel()
    reader.releaseLock()
  }
}

function frameType(chunk) {
  const choices = chunk.choices
  if (!Array.isArray(choices)) return 'other'
  if (choices.some(c => c?.delta?.content)) return 'text'
  if (choices.some(c => c?.delta?.tool_calls || c?.delta?.function_call)) return 'tool'
  if (choices.some(c => c?.delta?.reasoning_content || c?.delta?.reasoning)) return 'reasoning'
  if (choices.some(c => c?.finish_reason)) return 'finish'
  if (chunk.usage) return 'usage'
  return choices.length && choices.every(c => c?.delta && Object.keys(c.delta).every(k => k === 'role' || (k === 'content' && !c.delta.content))) ? 'preamble' : 'other'
}

export async function relayStream({ response, retry, signal, elapsedMs, emit, ping, onFrame }) {
  let ttfb = null
  let retryCause = null
  for (let attempt = 0; ; attempt++) {
    let last = 'none', ttft = null, usage = null, committed = false, finished = false, complete = false
    let code = 'incomplete_upstream_stream', transient = false
    const pending = []
    let previousType = null
    const flush = () => { for (const chunk of pending) emit(chunk); pending.length = 0 }
    try {
      if (attempt) response = await retry(signal)
      if (response.ok === false) {
        code = 'upstream_http_' + response.status
        await response.body?.cancel().catch(() => {})
      } else {
        for await (const { data, name } of events(response.body, signal, ping)) {
          if (signal.aborted) break
          if (data.trim() === '[DONE]' && name !== 'error') { complete = true; break }
          let chunk
          try { chunk = JSON.parse(data) } catch { code = name === 'error' ? 'upstream_error' : 'invalid_stream_event'; last = 'invalid'; break }
          ttfb ??= elapsedMs()
          if (!chunk || typeof chunk !== 'object' || Array.isArray(chunk)) { code = 'invalid_stream_event'; last = 'invalid'; break }
          if (chunk.error || name === 'error' || chunk.type === 'error') {
            last = 'error'; code = errorCode(chunk.error || chunk)
            onFrame?.(last, elapsedMs())
            transient = temporaryErrors.has(code)
            break
          }
          last = frameType(chunk)
          if (onFrame && last !== previousType) {
            onFrame(last, elapsedMs())
            previousType = last
          }
          if (last === 'text') ttft ??= elapsedMs()
          if (chunk.usage) usage = chunk.usage
          if (chunk.choices?.some(c => c?.finish_reason)) finished = true
          if (!committed && last === 'preamble' && pending.length < 8 && data.length < 8192) {
            pending.push(chunk)
          } else {
            committed = true; flush(); emit(chunk)
          }
        }
        if (finished && code === 'incomplete_upstream_stream' && last !== 'error' && last !== 'invalid') complete = true
      }
    } catch (err) {
      const net = err?.cause?.code || err?.code
      transient = networkErrors.has(net)
      code = transient ? net : 'stream_read_error'
    }
    if (signal.aborted) { complete = false; code = 'client_disconnected' }
    if (complete) flush()
    if (!complete && transient && !committed && !signal.aborted && !attempt && retry) {
      retryCause = code
      continue
    }
    return { ok: complete, code: complete ? null : code, last, retries: attempt, retryCause, ttft, ttfb, usage, clientClosed: signal.aborted }
  }
}

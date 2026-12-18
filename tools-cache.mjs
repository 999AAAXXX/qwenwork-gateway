import { createHash } from 'node:crypto'
const text = (x) => JSON.stringify(x) ?? 'null'
const digest = (x) => createHash('sha256').update(text(x)).digest('hex')
const cmp = (a, b) => a < b ? -1 : a > b ? 1 : 0

// Sort JSON object keys only. Strings and every array inside a schema are exact.
export function canonicalJSON(value) {
  if (Array.isArray(value)) return value.map(canonicalJSON)
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.keys(value).sort(cmp).map(k => [k, canonicalJSON(value[k])]))
  }
  return value
}
function hasCacheControl(value) {
  if (!value || typeof value !== 'object') return false
  return Object.hasOwn(value, 'cache_control') || Object.values(value).some(hasCacheControl)
}
const nameOf = (t) => t?.type === 'function' ? t.function?.name : null

export function normalizeTools(tools, enabled = true) {
  if (!enabled || !Array.isArray(tools)) return { tools, changed: false, reordered: false, policy: 'passthrough' }
  // Prefix breakpoints are positional. Unknown/built-in/custom tool formats and
  // duplicate names stay in their original list order; all fields are retained.
  if (hasCacheControl(tools)) return { tools, changed: false, reordered: false, policy: 'cache-control-passthrough' }
  const names = tools.map(nameOf)
  const sortable = names.every(n => typeof n === 'string' && n.length > 0) && new Set(names).size === names.length
  const out = canonicalJSON(tools)
  if (sortable) out.sort((a,b) => cmp(nameOf(a),nameOf(b)))
  return { tools: out, changed: text(tools) !== text(out),
    reordered: sortable && names.some((n,i) => n !== nameOf(out[i])), policy: sortable ? 'function-name-and-json-keys' : 'json-keys-only' }
}

// Diagnostics never supply tool definitions to inference. Only hashes are kept.
export function toolSignature(controls) {
  const list = Array.isArray(controls?.tools) ? controls.tools : []
  const parts = list.map((t, i) => {
    const n = `${t?.type || '?'}:${t?.function?.name || t?.name || i}`
    const fields = t?.type === 'function' && t.function ? t.function : t
    return { n, h: digest(canonicalJSON(t)), fields: Object.fromEntries(Object.keys(fields || {}).map(k=>[k,digest(canonicalJSON(fields[k]))])) }
  })
  const surface = digest(parts.map(p=>p.n).sort(cmp))
  return { raw: digest(controls), canonical: digest(canonicalJSON(controls)), surface, parts }
}
export function toolChanges(before, after) {
  if (!before) return []
  const a = new Map(before.parts.map(p=>[p.n,p])), b = new Map(after.parts.map(p=>[p.n,p]))
  const changes=[]
  for (const n of new Set([...a.keys(),...b.keys()])) {
    const x=a.get(n), y=b.get(n)
    if (!x || !y) changes.push({name:n,fields:[x?'removed':'added']})
    else if (x.h !== y.h) {
      const fields=[...new Set([...Object.keys(x.fields),...Object.keys(y.fields)])].filter(k=>x.fields[k]!==y.fields[k])
      changes.push({name:n,fields:fields.length?fields:['wrapper']})
    }
  }
  return changes
}

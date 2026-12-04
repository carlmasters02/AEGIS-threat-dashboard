/* ==========================================================================
   AEGIS on Cloudflare Workers

   scheduled (cron, every 5 min): refreshes each source whose cache has
     expired, using the same data layer as the Node server (lib/core.js).
     Only changed payloads are written to KV. Failures back off instead of
     rewriting a cache entry on every run. One small meta:schedule record
     holds freshness and cooldowns for the whole run.

   fetch: /api/<source> reads that source's cache entry and meta:schedule
     (DShield also reads the geo map, so country tags stay on the payload).
     /api/status is built from the same records. Everything else is a static
     asset from public/.

   Secrets (wrangler secret put): RADAR_API_TOKEN, CONTACT_EMAIL (optional)
   ========================================================================== */

import {
  SOURCE_NAMES, SECURITY_HEADERS, createSources, enrichDshield, resolveIps, pruneGeo, makeRedactor, userAgent,
} from '../lib/core.js'
import {
  canonicalJson, upstreamFailure, loadSchedule, makeKvCache, persistSchedule,
  presentSource, statusEntry, MAX_SERVE_STALE_MS,
} from '../lib/kv-cache.js'

const WARMING_UP = 'Collecting data: the first refresh runs within 5 minutes of deployment.'

const sleep = ms => new Promise(r => setTimeout(r, ms))

function makeGetJson(ua) {
  return async function getJson(url, { headers = {}, timeout = 45000 } = {}) {
    const res = await fetch(url, {
      headers: { 'User-Agent': ua, Accept: 'application/json, text/plain, */*', ...headers },
      signal: AbortSignal.timeout(timeout),
    })
    const text = await res.text()
    const host = new URL(url).host
    if (!res.ok) throw new Error(upstreamFailure({ host, status: res.status, statusText: res.statusText, text }))
    try {
      return JSON.parse(text)
    } catch {
      throw new Error(upstreamFailure({ host, status: res.status, statusText: res.statusText, text }))
    }
  }
}

/* Attach AS countries to DShield's top attacker IPs. Writes `geo` only when
   the map actually changes. Skipped entirely while ISC is blocking us. */
async function geolocate(kv, schedule, data, getJson, sleepFn) {
  const geo = (await kv.get('geo', 'json')) || {}
  const before = canonicalJson(geo)
  const first = enrichDshield(data, geo)
  if (!first.pendingIps.length) return
  await resolveIps(first.pendingIps, geo, { getJson, sleep: sleepFn })
  pruneGeo(geo)
  if (canonicalJson(geo) === before) return
  await kv.put('geo', JSON.stringify(geo))
  schedule.writes.push('geo')
}

export async function refreshAll(env, deps = {}) {
  const kv = env.DATA
  const nowFn = deps.now || Date.now
  const sleepFn = deps.sleep || sleep
  const token = (env.RADAR_API_TOKEN || '').trim()
  const redact = makeRedactor(token)
  const getJson = deps.getJson || makeGetJson(userAgent((env.CONTACT_EMAIL || '').trim()))
  const schedule = loadSchedule(await kv.get('meta:schedule', 'json'))
  const cached = makeKvCache(kv, redact, schedule, nowFn)
  const sources = createSources({ getJson, cached, sleep: sleepFn, radarToken: token })

  const results = await Promise.allSettled(SOURCE_NAMES.map(async name => {
    const entry = await cached(`src:${name}`, sources[name].ttl, sources[name].load)
    // Geolocate only a clean snapshot. A blocked DShield entry must not fan out
    // into per-IP lookups against the same host on every cron run.
    if (name === 'dshield' && entry.value && !entry.error) {
      await geolocate(kv, schedule, entry.value, getJson, sleepFn)
    }
    return entry
  }))

  await persistSchedule(kv, schedule)

  const summary = {}
  results.forEach((r, i) => {
    const name = SOURCE_NAMES[i]
    if (r.status === 'fulfilled') summary[name] = { at: r.value.at || null, error: r.value.error || null }
    else summary[name] = { error: redact(r.reason?.message || 'Refresh failed') }
  })
  console.log(JSON.stringify({ message: 'refresh complete', writes: schedule.writes, summary }))
  return { writes: schedule.writes, summary }
}

/* ------------------------------------------------------------------ responses */

function withSecurityHeaders(response, url) {
  const res = new Response(response.body, response)
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.headers.set(k, v)
  if (url.protocol === 'https:') res.headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
  return res
}

function json(status, body, url) {
  return withSecurityHeaders(new Response(typeof body === 'string' ? body : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  }), url)
}

function checkedAtFor(schedule, name) {
  const t = schedule?.checkedAt?.[`src:${name}`]
  return Number.isFinite(t) ? t : undefined
}

async function buildStatus(env) {
  const token = (env.RADAR_API_TOKEN || '').trim()
  const [schedule, ...entries] = await Promise.all([
    env.DATA.get('meta:schedule', 'json'),
    ...SOURCE_NAMES.map(name => env.DATA.get(`cache:src:${name}`, 'json')),
  ])
  const status = {}
  SOURCE_NAMES.forEach((name, i) => {
    status[name] = statusEntry(name, entries[i] || {}, Date.now(), checkedAtFor(schedule, name))
  })
  status.radar = { ...(status.radar || {}), configured: !!token }
  return status
}

async function handleApi(name, env, url) {
  if (name === 'status') return json(200, await buildStatus(env), url)
  if (!SOURCE_NAMES.includes(name)) return json(404, { error: 'Unknown source' }, url)
  const [entry, schedule] = await Promise.all([
    env.DATA.get(`cache:src:${name}`, 'json'),
    env.DATA.get('meta:schedule', 'json'),
  ])
  if (!entry || (entry.value === undefined && !entry.error)) {
    return json(503, { source: name, error: WARMING_UP, data: null }, url)
  }
  const checkedAt = checkedAtFor(schedule, name)
  const verifiedAt = checkedAt || entry.at
  const tooOld = name === 'dshield' && entry.error && verifiedAt && Date.now() - verifiedAt > MAX_SERVE_STALE_MS
  let data = entry.value
  if (name === 'dshield' && entry.value && !tooOld) {
    const geo = (await env.DATA.get('geo', 'json')) || {}
    data = enrichDshield(entry.value, geo).data
  }
  return json(200, presentSource(name, entry, { data, checkedAt }), url)
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url)
    try {
      if (request.method !== 'GET' && request.method !== 'HEAD') {
        return withSecurityHeaders(new Response('Method not allowed', { status: 405, headers: { Allow: 'GET, HEAD' } }), url)
      }
      if (url.pathname.startsWith('/api/')) return await handleApi(url.pathname.slice(5), env, url)
      return withSecurityHeaders(await env.ASSETS.fetch(request), url)
    } catch (err) {
      console.error(JSON.stringify({ message: 'request failed', path: url.pathname, error: makeRedactor(env.RADAR_API_TOKEN)(err.message) }))
      return withSecurityHeaders(new Response('Server error', { status: 500 }), url)
    }
  },

  async scheduled(controller, env, ctx) {
    ctx.waitUntil(refreshAll(env))
  },
}

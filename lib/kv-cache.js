/* ==========================================================================
   KV write policy for the Worker cron.

   The free plan allows 1,000 KV writes per day. Writes are skipped when the
   stored JSON would not change, and a failed source waits out a cooldown
   instead of being fetched (and rewritten) on every 5-minute cron run.
   Freshness timestamps for unchanged payloads live in one small schedule
   record, so a refresh that finds the same data costs one write per cron
   run rather than one write per key.
   ========================================================================== */

import { MIN, HOUR } from './core.js'

/* Steps after a normal failure (attempt 1, 2, …). A hard ISC block skips
   straight to the cap: their own guidance is a couple of pulls a day. */
const BACKOFF_STEPS_MS = [15 * MIN, 30 * MIN, 60 * MIN, 2 * HOUR, 4 * HOUR, 12 * HOUR]
const BLOCK_BACKOFF_MS = 12 * HOUR

/* Past this, a failing DShield snapshot is not served. The panels then show
   the source as unavailable instead of numbers from weeks ago. */
export const MAX_SERVE_STALE_MS = 48 * HOUR

export function isAccessRestricted(error) {
  return /access restricted/i.test(error || '')
}

export function backoffDelayMs(failures, error) {
  if (isAccessRestricted(error)) return BLOCK_BACKOFF_MS
  const n = Math.max(1, failures | 0)
  return BACKOFF_STEPS_MS[Math.min(n, BACKOFF_STEPS_MS.length) - 1]
}

/* Stable JSON for equality. Key order from JSON.parse follows insertion, but
   loaders rebuild objects from scratch, so compare a sorted form. */
export function canonicalJson(value) {
  return JSON.stringify(canonicalize(value)) ?? 'undefined'
}

function canonicalize(value) {
  if (Array.isArray(value)) return value.map(canonicalize)
  if (value && typeof value === 'object') {
    const out = {}
    for (const key of Object.keys(value).sort()) {
      if (value[key] !== undefined) out[key] = canonicalize(value[key])
    }
    return out
  }
  return value
}

/* Short, stable text for logs, KV and the sources panel. The Access Restricted
   page is a long HTML document; storing that slice made every retry look new. */
export function upstreamFailure({ host, status, statusText, text }) {
  const body = String(text || '')
  const flat = body.replace(/\s+/g, ' ').slice(0, 160)
  if (/isc\.sans\.edu|dshield\.org/i.test(host || '') && isAccessRestricted(body)) {
    return 'SANS ISC is blocking this dashboard (Access Restricted). Retries are paused.'
  }
  if (status && (status < 200 || status >= 300)) {
    const hint = status === 429 ? ' (rate limited — will retry later)' : ''
    return `${status} ${statusText || ''} from ${host}${hint}: ${flat}`.replace(/\s+/g, ' ').trim()
  }
  return `Non-JSON response from ${host}: ${flat}`
}

export function readableError(error) {
  if (!error) return null
  if (isAccessRestricted(error)) {
    return 'SANS ISC is blocking this dashboard (Access Restricted). Retries are paused.'
  }
  return error
}

export function loadSchedule(raw) {
  const s = raw && typeof raw === 'object' ? raw : {}
  return {
    checkedAt: { ...(s.checkedAt || {}) },
    backoffUntil: { ...(s.backoffUntil || {}) },
    failures: { ...(s.failures || {}) },
    errors: { ...(s.errors || {}) },
    dirty: false,
    writes: [],
  }
}

export function scheduleToJson(schedule) {
  return JSON.stringify({
    checkedAt: schedule.checkedAt,
    backoffUntil: schedule.backoffUntil,
    failures: schedule.failures,
    errors: schedule.errors,
  })
}

export async function persistSchedule(kv, schedule) {
  if (!schedule.dirty) return false
  await kv.put('meta:schedule', scheduleToJson(schedule))
  schedule.dirty = false
  schedule.writes.push('meta:schedule')
  return true
}

function rememberWrite(schedule, key) {
  schedule.writes.push(key)
}

function cacheRecord(entry) {
  const out = {}
  if (entry.value !== undefined) out.value = entry.value
  if (entry.at != null) out.at = entry.at
  if (entry.error) out.error = entry.error
  if (entry.errorAt) out.errorAt = entry.errorAt
  return out
}

/* KV-backed cache. `schedule` is the shared per-run record (one write at the
   end). `nowFn` is injectable for tests. */
export function makeKvCache(kv, redact, schedule, nowFn = Date.now) {
  return async function cached(key, ttl, loader) {
    const kvKey = `cache:${key}`
    const entry = (await kv.get(kvKey, 'json')) || {}
    const now = nowFn()
    const backoffUntil = schedule.backoffUntil[key] || 0
    if (backoffUntil && now < backoffUntil) {
      const error = schedule.errors[key] || entry.error || 'backing off'
      if (entry.value !== undefined) return { ...entry, error }
      throw new Error(error)
    }

    const checkedAt = schedule.checkedAt[key] || entry.at || 0
    const blocked = !!(entry.error || schedule.errors[key])
    if (entry.value !== undefined && !blocked && now - checkedAt < ttl) return entry

    try {
      const value = await loader()
      const changed = entry.value === undefined || canonicalJson(value) !== canonicalJson(entry.value)
      const hadError = blocked
      if (schedule.backoffUntil[key] || schedule.failures[key] || schedule.errors[key]) {
        delete schedule.backoffUntil[key]
        delete schedule.failures[key]
        delete schedule.errors[key]
        schedule.dirty = true
      }
      if (!changed && !hadError) {
        if (schedule.checkedAt[key] !== now) {
          schedule.checkedAt[key] = now
          schedule.dirty = true
        }
        return entry.at != null ? entry : { ...entry, value, at: now }
      }
      const fresh = { value, at: now }
      await kv.put(kvKey, JSON.stringify(fresh))
      rememberWrite(schedule, kvKey)
      schedule.checkedAt[key] = now
      schedule.dirty = true
      return fresh
    } catch (err) {
      const error = redact(err instanceof Error ? err.message : String(err)) || 'Refresh failed'
      const failures = (schedule.failures[key] || 0) + 1
      schedule.failures[key] = failures
      schedule.backoffUntil[key] = now + backoffDelayMs(failures, error)
      schedule.errors[key] = error
      schedule.dirty = true
      const sameError = entry.error === error
      if (!sameError) {
        const failed = cacheRecord({ ...entry, error, errorAt: now })
        await kv.put(kvKey, JSON.stringify(failed))
        rememberWrite(schedule, kvKey)
      }
      if (entry.value !== undefined) return { ...entry, error, errorAt: entry.errorAt || now }
      throw new Error(error)
    }
  }
}

/* Shape served by /api/<source>. `data` overrides entry.value (DShield geo).
   `checkedAt` is the last successful fetch from meta:schedule. The cache entry's
   own `at` stays at the last time the bytes changed, so a quiet feed is not
   rewritten just to bump a timestamp; the response still reports the check.
   Returns null when the source has never loaded. */
export function presentSource(name, entry, { now = Date.now(), data, checkedAt } = {}) {
  if (!entry || (entry.value === undefined && !entry.error)) return null
  const error = readableError(entry.error)
  const verifiedAt = checkedAt || entry.at || null
  const hideStale = name === 'dshield' && !!error && !!verifiedAt && now - verifiedAt > MAX_SERVE_STALE_MS
  const fetchedAt = verifiedAt ? new Date(verifiedAt).toISOString() : null
  if (entry.value === undefined || hideStale) {
    const when = verifiedAt ? new Date(verifiedAt).toISOString().slice(0, 10) : null
    return {
      source: name,
      fetchedAt,
      stale: false,
      error: hideStale && when ? `${error} Last good data (${when}) is too old to show.` : error,
      data: null,
    }
  }
  return {
    source: name,
    fetchedAt,
    stale: !!error,
    error,
    data: data !== undefined ? data : entry.value,
  }
}

export function statusEntry(name, entry, now = Date.now(), checkedAt) {
  const presented = presentSource(name, entry, { now, checkedAt })
  if (!presented) return { fetchedAt: null, error: null }
  return { fetchedAt: presented.fetchedAt, error: presented.error }
}

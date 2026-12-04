import assert from 'node:assert/strict'
import test from 'node:test'
import { userAgent } from '../lib/core.js'
import worker from '../worker/index.js'
import { HOUR } from '../lib/core.js'
import {
  backoffDelayMs, canonicalJson, upstreamFailure, loadSchedule, makeKvCache, presentSource,
  MAX_SERVE_STALE_MS,
} from '../lib/kv-cache.js'

function memoryKv(initial = {}) {
  const store = new Map(Object.entries(initial))
  const puts = []
  return {
    puts,
    store,
    async get(key, type) {
      if (!store.has(key)) return null
      const raw = store.get(key)
      return type === 'json' ? JSON.parse(raw) : raw
    },
    async put(key, value) {
      puts.push(key)
      store.set(key, value)
    },
  }
}

test('user agent always carries a contact URL, and the operator email when set', () => {
  const plain = userAgent('')
  assert.match(plain, /AEGIS-threat-dashboard\/2\.0/)
  assert.match(plain, /https:\/\/aegisthreatdashboard\.com/)
  assert.doesNotMatch(plain, /ops@/)
  assert.match(userAgent('ops@example.com'), /ops@example\.com/)
})

test('access-restricted responses become a stable short error', () => {
  const html = '<!doctype html><html><title>Access Restricted - SANS Internet Storm Center</title><body>no</body>'
  const message = upstreamFailure({ host: 'isc.sans.edu', status: 200, statusText: 'OK', text: html })
  assert.match(message, /Access Restricted/)
  assert.doesNotMatch(message, /doctype|html/i)
  assert.equal(
    upstreamFailure({ host: 'isc.sans.edu', status: 403, statusText: 'Forbidden', text: html }),
    message,
  )
})

test('backoff grows for ordinary failures and is 12 hours for an ISC block', () => {
  assert.equal(backoffDelayMs(1, '503 from example'), 15 * 60 * 1000)
  assert.equal(backoffDelayMs(2, '503 from example'), 30 * 60 * 1000)
  assert.equal(backoffDelayMs(3, '503 from example'), 60 * 60 * 1000)
  assert.equal(backoffDelayMs(99, '503 from example'), 12 * HOUR)
  const blocked = 'SANS ISC is blocking this dashboard (Access Restricted). Retries are paused.'
  assert.equal(backoffDelayMs(1, blocked), 12 * HOUR)
  assert.equal(backoffDelayMs(4, blocked), 12 * HOUR)
})

test('canonical JSON ignores key order', () => {
  assert.equal(canonicalJson({ b: 1, a: { d: 2, c: 3 } }), canonicalJson({ a: { c: 3, d: 2 }, b: 1 }))
  assert.notEqual(canonicalJson({ a: 1 }), canonicalJson({ a: 2 }))
})

test('unchanged payloads are not written again; failures do not retry inside the cooldown', async () => {
  let now = 1_700_000_000_000
  const kv = memoryKv()
  const schedule = loadSchedule(null)
  let loads = 0
  const cached = makeKvCache(kv, s => s, schedule, () => now)
  const load = async () => {
    loads += 1
    return { n: 1 }
  }

  const first = await cached('src:kev', HOUR, load)
  assert.equal(first.value.n, 1)
  assert.deepEqual(kv.puts, ['cache:src:kev'])

  now += 5 * 60 * 1000
  kv.puts.length = 0
  const fresh = await cached('src:kev', HOUR, load)
  assert.equal(fresh.value.n, 1)
  assert.equal(loads, 1)
  assert.deepEqual(kv.puts, [])

  now += HOUR
  kv.puts.length = 0
  const again = await cached('src:kev', HOUR, load)
  assert.equal(again.at, first.at)
  assert.equal(loads, 2)
  assert.deepEqual(kv.puts, [])
  assert.equal(schedule.checkedAt['src:kev'], now)
  assert.equal(schedule.dirty, true)

  now += HOUR
  kv.puts.length = 0
  schedule.dirty = false
  const changed = await cached('src:kev', HOUR, async () => ({ n: 2 }))
  assert.equal(changed.value.n, 2)
  assert.deepEqual(kv.puts, ['cache:src:kev'])
})

test('a failed source with a cached value is not rewritten or refetched until the cooldown ends', async () => {
  let now = 1_700_000_000_000
  const kv = memoryKv({
    'cache:src:dshield': JSON.stringify({ value: { infocon: 'green' }, at: now - 2 * HOUR }),
  })
  const schedule = loadSchedule(null)
  let loads = 0
  const cached = makeKvCache(kv, s => s, schedule, () => now)
  const boom = async () => {
    loads += 1
    throw new Error('SANS ISC is blocking this dashboard (Access Restricted). Retries are paused.')
  }

  const failed = await cached('src:dshield', HOUR, boom)
  assert.equal(failed.value.infocon, 'green')
  assert.match(failed.error, /Access Restricted/)
  assert.deepEqual(kv.puts, ['cache:src:dshield'])
  assert.equal(loads, 1)

  now += 60 * 60 * 1000
  kv.puts.length = 0
  const held = await cached('src:dshield', HOUR, boom)
  assert.equal(held.value.infocon, 'green')
  assert.equal(loads, 1)
  assert.deepEqual(kv.puts, [])

  now += 12 * HOUR
  kv.puts.length = 0
  const retried = await cached('src:dshield', HOUR, boom)
  assert.equal(loads, 2)
  assert.match(retried.error, /Access Restricted/)
  assert.deepEqual(kv.puts, [])
  assert.ok(schedule.dirty)
  assert.ok(schedule.backoffUntil['src:dshield'] > now)
})

test('ordinary failures back off and do not rewrite an unchanged error', async () => {
  let now = 1_700_000_000_000
  const kv = memoryKv()
  const schedule = loadSchedule(null)
  let loads = 0
  const cached = makeKvCache(kv, s => s, schedule, () => now)
  const boom = async () => {
    loads += 1
    throw new Error('429 Too Many Requests from api.ransomware.live (rate limited — will retry later)')
  }

  await assert.rejects(cached('rl:press', HOUR, boom))
  assert.equal(loads, 1)
  assert.deepEqual(kv.puts, ['cache:rl:press'])

  now += 10 * 60 * 1000
  kv.puts.length = 0
  await assert.rejects(cached('rl:press', HOUR, boom))
  assert.equal(loads, 1)
  assert.deepEqual(kv.puts, [])

  now += 15 * 60 * 1000
  kv.puts.length = 0
  await assert.rejects(cached('rl:press', HOUR, boom))
  assert.equal(loads, 2)
  assert.deepEqual(kv.puts, [])
})

test('DShield older than 48 hours is withheld; a recent failure stays stale-but-served', () => {
  const now = Date.UTC(2026, 11, 4, 12, 0, 0)
  const recent = presentSource('dshield', {
    value: { infocon: 'green' },
    at: now - HOUR,
    error: 'SANS ISC is blocking this dashboard (Access Restricted). Retries are paused.',
  }, { now })
  assert.equal(recent.stale, true)
  assert.equal(recent.data.infocon, 'green')
  assert.match(recent.error, /Retries are paused/)

  const ancient = presentSource('dshield', {
    value: { infocon: 'green', daily: [{ records: 1 }] },
    at: now - MAX_SERVE_STALE_MS - HOUR,
    error: '<!doctype html><title>Access Restricted - SANS Internet Storm Center</title>',
  }, { now })
  assert.equal(ancient.data, null)
  assert.equal(ancient.stale, false)
  assert.match(ancient.error, /Access Restricted/)
  assert.match(ancient.error, /too old to show/)
  assert.doesNotMatch(ancient.error, /doctype/)

  const kev = presentSource('kev', {
    value: { total: 3 },
    at: now - 7 * 24 * HOUR,
    error: '503 from www.cisa.gov',
  }, { now })
  assert.equal(kev.data.total, 3)
  assert.equal(kev.stale, true)

  // A quiet feed keeps its old bytes, but fetchedAt follows the last successful check.
  const quiet = presentSource('kev', { value: { total: 3 }, at: now - 7 * 24 * HOUR }, { now, checkedAt: now - 5 * 60 * 1000 })
  assert.equal(quiet.fetchedAt, new Date(now - 5 * 60 * 1000).toISOString())
  assert.equal(quiet.stale, false)
  assert.equal(quiet.data.total, 3)
})

test('GET /api keeps the existing JSON shape and withholds a long-stale DShield block', async () => {
  const now = Date.UTC(2026, 11, 4, 12, 0, 0)
  const kv = memoryKv({
    'cache:src:kev': JSON.stringify({ value: { total: 2 }, at: now - HOUR }),
    'cache:src:dshield': JSON.stringify({
      value: { infocon: 'green', attackers: [{ ip: '203.0.113.4', reports: 3, targets: 1 }] },
      at: Date.UTC(2026, 10, 17, 7, 26, 4),
      error: '<title>Access Restricted - SANS Internet Storm Center</title>',
    }),
    geo: JSON.stringify({ '203.0.113.4': { cc: 'US', asname: 'Example', at: now } }),
  })
  const env = { DATA: kv, RADAR_API_TOKEN: 'tok' }

  const kevRes = await worker.fetch(new Request('https://aegisthreatdashboard.com/api/kev'), env)
  assert.equal(kevRes.status, 200)
  assert.match(kevRes.headers.get('content-type'), /application\/json/)
  const kev = await kevRes.json()
  assert.deepEqual(Object.keys(kev).sort(), ['data', 'error', 'fetchedAt', 'source', 'stale'])
  assert.equal(kev.source, 'kev')
  assert.equal(kev.stale, false)
  assert.equal(kev.error, null)
  assert.equal(kev.data.total, 2)
  assert.equal(kev.fetchedAt, new Date(now - HOUR).toISOString())

  const dsRes = await worker.fetch(new Request('https://aegisthreatdashboard.com/api/dshield'), env)
  const dshield = await dsRes.json()
  assert.equal(dsRes.status, 200)
  assert.equal(dshield.data, null)
  assert.equal(dshield.stale, false)
  assert.match(dshield.error, /Access Restricted/)
  assert.match(dshield.error, /too old to show/)
  assert.equal(dshield.fetchedAt, '2026-11-17T07:26:04.000Z')

  const statusRes = await worker.fetch(new Request('https://aegisthreatdashboard.com/api/status'), env)
  const status = await statusRes.json()
  assert.equal(status.radar.configured, true)
  assert.equal(status.kev.error, null)
  assert.equal(status.kev.fetchedAt, new Date(now - HOUR).toISOString())
  assert.match(status.dshield.error, /too old to show/)
  assert.equal(status.ransomware.fetchedAt, null)

  kv.store.set('cache:src:dshield', JSON.stringify({
    value: { infocon: 'green', attackers: [{ ip: '203.0.113.4', reports: 3, targets: 1 }] },
    at: now - 30 * 60 * 1000,
  }))
  const liveRes = await worker.fetch(new Request('https://aegisthreatdashboard.com/api/dshield'), env)
  const live = await liveRes.json()
  assert.equal(live.stale, false)
  assert.equal(live.error, null)
  assert.equal(live.data.infocon, 'green')
  assert.equal(live.data.attackers[0].cc, 'US')
  assert.equal(live.data.attackers[0].asname, 'Example')
  assert.equal(live.data.countries.US, 3)
  assert.equal(live.data.geoPending, 0)

  const warming = await worker.fetch(new Request('https://aegisthreatdashboard.com/api/radar'), env)
  assert.equal(warming.status, 503)
  const body = await warming.json()
  assert.equal(body.data, null)
  assert.match(body.error, /Collecting data/)

  const missing = await worker.fetch(new Request('https://aegisthreatdashboard.com/api/nope'), env)
  assert.equal(missing.status, 404)
})

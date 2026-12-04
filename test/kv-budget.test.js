import assert from 'node:assert/strict'
import test from 'node:test'
import { refreshAll } from '../worker/index.js'

const MIN = 60 * 1000
const CRON_MS = 5 * MIN
const CRONS_PER_DAY = (24 * 60) / 5

function memoryKv() {
  const store = new Map()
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

function tally(puts) {
  const counts = {}
  for (const key of puts) counts[key] = (counts[key] || 0) + 1
  return counts
}

/* Minimal bodies that satisfy the real loaders in lib/core.js. `churn` changes
   a field those loaders keep, so every refresh looks like new data. */
function fakeJson(url, ctx) {
  const u = String(url)
  if (u.includes('isc.sans.edu')) {
    if (ctx.blockDshield) {
      throw new Error('SANS ISC is blocking this dashboard (Access Restricted). Retries are paused.')
    }
    if (u.includes('/infocon')) return { status: ctx.churn ? (ctx.step % 2 ? 'yellow' : 'green') : 'green' }
    if (u.includes('/dailysummary')) {
      return [{ date: '2026-12-03', records: ctx.churn ? 1000 + ctx.step : 1000, sources: 4, targets: 2 }]
    }
    if (u.includes('/topports')) return [{ targetport: 22, records: 9, targets: 2, sources: 3 }]
    if (u.includes('/topips')) {
      return [{ source: ctx.churn ? `203.0.113.${ctx.step % 40}` : '203.0.113.4', reports: 8, targets: 1 }]
    }
    if (u.includes('/ip/')) return { ip: { ascountry: 'US', asname: 'Example Net' } }
  }
  if (u.includes('known_exploited_vulnerabilities.json')) {
    return {
      catalogVersion: ctx.churn ? `v${ctx.step}` : 'v1',
      dateReleased: '2026-12-03T00:00:00.000Z',
      count: 1,
      vulnerabilities: [{
        cveID: 'CVE-2026-0001',
        vendorProject: 'Example',
        product: 'Widget',
        vulnerabilityName: 'Example bug',
        shortDescription: 'A bug',
        dateAdded: '2026-12-03',
        dueDate: '2026-12-20',
        knownRansomwareCampaignUse: 'Unknown',
      }],
    }
  }
  if (u.includes('api.first.org')) {
    return { data: [{ cve: 'CVE-2026-0001', epss: '0.1', percentile: '0.5', date: '2026-12-03' }] }
  }
  if (u.includes('api.ransomware.live') && u.includes('/victims/')) {
    return [{
      victim: ctx.churn ? `Victim ${ctx.step}` : 'Victim',
      group: 'Group',
      country: 'US',
      activity: 'Tech',
      discovered: '2026-12-04T00:00:00.000Z',
      url: 'http://example.com/post',
    }]
  }
  if (u.includes('recentcyberattacks')) {
    return [{
      date: '2026-12-03',
      title: ctx.churn ? `Headline ${ctx.step}` : 'Headline',
      country: 'US',
      url: 'http://example.com/news',
    }]
  }
  if (u.includes('feodotracker.abuse.ch')) {
    return [{
      ip_address: '203.0.113.10',
      port: 443,
      status: 'online',
      country: 'US',
      malware: 'TestBot',
      as_name: 'Example',
      first_seen: '2026-12-01',
      last_online: ctx.churn ? `2026-12-04T00:${String(ctx.step % 60).padStart(2, '0')}:00` : '2026-12-04',
    }]
  }
  if (u.includes('urlhaus.abuse.ch')) {
    return {
      1: [{
        dateadded: '2026-12-04 00:00:00 UTC',
        url: ctx.churn ? `http://evil.example/${ctx.step}` : 'http://evil.example/a',
        threat: 'malware_download',
        tags: ['test'],
        url_status: 'online',
        urlhaus_link: 'https://urlhaus.abuse.ch/url/1/',
      }],
    }
  }
  if (u.includes('api.cloudflare.com')) {
    const value = ctx.churn ? ctx.step + 1 : 1
    return {
      success: true,
      result: {
        top_0: [{
          targetCountryAlpha2: 'US', targetCountryName: 'United States',
          originCountryAlpha2: 'CN', originCountryName: 'China',
          clientCountryAlpha2: 'US', clientCountryName: 'United States',
          value,
        }],
        summary_0: { generic: value },
        meta: { normalization: 'percentage' },
        serie_0: { timestamps: ['2026-12-04T00:00:00Z'], values: [value] },
        annotations: [],
      },
    }
  }
  throw new Error(`unhandled fixture URL ${u}`)
}

async function simulateDay({ churn = false, blockDshield = false } = {}) {
  const realNow = Date.now
  const realLog = console.log
  let clock = Date.UTC(2026, 11, 4, 0, 5, 0)
  let step = 0
  let iscCalls = 0
  const kv = memoryKv()
  const env = { DATA: kv, RADAR_API_TOKEN: 'test-token', CONTACT_EMAIL: 'ops@example.com' }
  Date.now = () => clock
  console.log = () => {}
  try {
    for (let i = 0; i < CRONS_PER_DAY; i++) {
      step = i
      const { summary } = await refreshAll(env, {
        sleep: async () => {},
        getJson: async url => {
          if (String(url).includes('isc.sans.edu')) iscCalls += 1
          return fakeJson(url, { churn, blockDshield, step })
        },
      })
      if (!blockDshield) {
        for (const name of ['kev', 'ransomware', 'dshield', 'abusech', 'radar']) {
          assert.equal(summary[name].error, null, `${name} failed during ${churn ? 'churn' : 'stable'} run: ${summary[name].error}`)
        }
      } else {
        assert.match(summary.dshield.error, /Access Restricted/)
        assert.equal(summary.kev.error, null)
      }
      clock += CRON_MS
    }
  } finally {
    Date.now = realNow
    console.log = realLog
  }
  return { puts: kv.puts, counts: tally(kv.puts), iscCalls }
}

test('a simulated day of cron runs stays under the 1,000 KV write cap', async () => {
  const stable = await simulateDay({ churn: false, blockDshield: false })
  const blocked = await simulateDay({ churn: false, blockDshield: true })
  const churn = await simulateDay({ churn: true, blockDshield: false })

  console.log(JSON.stringify({
    stable: { total: stable.puts.length, iscCalls: stable.iscCalls, counts: stable.counts },
    blocked: { total: blocked.puts.length, iscCalls: blocked.iscCalls, counts: blocked.counts },
    churn: { total: churn.puts.length, iscCalls: churn.iscCalls, counts: churn.counts },
  }, null, 2))

  // Headroom under the free-plan cap of 1,000 writes/day. Churn is the worst
  // case: every refreshed payload differs, including a new DShield attacker IP.
  assert.ok(churn.puts.length < 800, `worst-case writes/day ${churn.puts.length}`)
  assert.ok(stable.puts.length < 500, `unchanged-feed writes/day ${stable.puts.length}`)
  assert.ok(blocked.puts.length < 500, `DShield-blocked writes/day ${blocked.puts.length}`)

  // The block is stored once, then retried twice in the day (12-hour cooldown),
  // four ISC requests per try. It must not be polled on all 288 crons.
  assert.equal(blocked.counts['cache:src:dshield'], 1)
  assert.equal(blocked.iscCalls, 8)
  assert.ok(!blocked.counts.geo, 'geo lookups must not run while ISC is blocking')
})

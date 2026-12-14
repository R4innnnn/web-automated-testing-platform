import test from 'node:test'
import assert from 'node:assert/strict'
import { createJobFeed } from '../src/jobFeed.js'

function harness(t) {
  const feed = createJobFeed()
  const timers = new Map()
  const calls = []
  const state = { rows: [], fail: false }
  const doc = Object.assign(new EventTarget(), { hidden: false })
  const saved = {}
  for (const name of ['document', 'fetch', 'setTimeout', 'clearTimeout', 'BroadcastChannel']) {
    saved[name] = globalThis[name]
  }
  globalThis.document = doc
  globalThis.BroadcastChannel = class {
    constructor() { state.channel = this }
    close() { this.closed = true }
  }
  globalThis.setTimeout = (fn, ms) => { timers.set(fn, ms); return fn }
  globalThis.clearTimeout = fn => timers.delete(fn)
  globalThis.fetch = async url => {
    calls.push(url)
    if (state.fail) throw Error('offline')
    const id = url.split('/')[3]
    const value = id ? { id, status: 'completed', result: { id } } : {
      active: state.rows.filter(job => ['queued', 'running', 'cancelling'].includes(job.status)),
      items: state.rows.filter(job => ['completed', 'cancelled', 'failed'].includes(job.status)),
      page: 1, total: state.rows.length
    }
    return { ok: true, json: async () => value }
  }
  t.after(() => {
    feed.unmount()
    Object.assign(globalThis, saved)
  })
  async function tick(ms = 2000) {
    assert.deepEqual([...timers.values()], [ms])
    const fn = timers.keys().next().value
    timers.delete(fn)
    await fn()
  }
  return { feed, timers, calls, state, doc, tick }
}

const row = (id, status) => ({ id, status, progress: { pages: 2 } })
const settle = () => new Promise(resolve => setImmediate(resolve))

test('idle, manual refresh, cross-tab notification, visibility and unmount', async t => {
  const { feed, timers, calls, state, doc } = harness(t)
  await feed.mount()
  assert.equal(timers.size, 0)
  await feed.refresh()
  assert.equal(calls.length, 2)
  state.rows = [row('a', 'running')]
  await state.channel.onmessage()
  assert.equal(timers.size, 1)
  doc.hidden = true
  doc.dispatchEvent(new Event('visibilitychange'))
  await state.channel.onmessage()
  assert.equal(calls.length, 3)
  assert.equal(timers.size, 0)
  doc.hidden = false
  doc.dispatchEvent(new Event('visibilitychange'))
  await settle()
  assert.equal(calls.length, 4)
  assert.equal(timers.size, 1)
  feed.unmount()
  assert.equal(timers.size, 0)
  assert.ok(state.channel.closed)
})

test('one list per round, final detail once, continue for other jobs until idle', async t => {
  const { feed, timers, calls, state, tick } = harness(t)
  state.rows = [row('b', 'queued'), row('a', 'running')]
  await feed.mount()
  assert.equal(feed.selected.value.id, 'a')
  await tick()
  assert.deepEqual(calls, Array(2).fill('/api/jobs?page=1&page_size=10'))
  state.rows = [row('b', 'running'), row('a', 'completed')]
  await tick()
  assert.equal(feed.selected.value.result.id, 'a')
  await tick()
  state.rows = [row('b', 'failed'), row('a', 'completed')]
  await tick()
  assert.equal(calls.filter(url => url.endsWith('/a')).length, 1)
  assert.equal(feed.selected.value.id, 'a')
  assert.equal(timers.size, 0)
})

test('selection survives out-of-order details and a slow request never overlaps a timer', async t => {
  const { feed, timers } = harness(t)
  await feed.mount()
  const read = globalThis.fetch
  let release
  globalThis.fetch = url => url.endsWith('/a')
    ? new Promise(resolve => { release = () => resolve(read(url)) }) : read(url)
  const first = feed.openJob('a')
  await settle()
  assert.deepEqual([...timers.values()], [10000])
  await feed.openJob('b')
  release()
  await first
  assert.equal(feed.selected.value.result.id, 'b')
  assert.equal(timers.size, 0)
})

test('transient sync error backs off then stops after successful idle refresh', async t => {
  const { feed, state, tick, timers } = harness(t)
  state.fail = true
  await feed.mount()
  assert.ok(feed.syncError.value)
  await tick(4000)
  state.fail = false
  await tick(8000)
  assert.equal(feed.syncError.value, '')
  assert.equal(timers.size, 0)
})

test('missing historical detail after a database change does not cause infinite polling', async t => {
  const { feed, timers } = harness(t)
  await feed.mount()
  const read = globalThis.fetch
  globalThis.fetch = async url => url.endsWith('/gone') ? { status: 404 } : read(url)
  await feed.openJob('gone')
  assert.equal(feed.selected.value, null)
  assert.equal(timers.size, 0)
})

test('history filtering keeps the cancelling job live and accepts a clamped page', async t => {
  const { feed, state, timers, calls, tick } = harness(t)
  state.rows = [row('a', 'cancelling')]
  await feed.mount()
  await feed.changeHistory(3, 20, 'text & more', 'failed')
  assert.equal(calls.at(-1), '/api/jobs?page=3&page_size=20&q=text+%26+more&status=failed')
  assert.equal(feed.page.value, 1)
  assert.equal(feed.selected.value.status, 'cancelling')
  state.rows = []
  await tick()
  assert.equal(timers.size, 0)
})

import { ref } from 'vue'

const active = job => ['running', 'queued', 'cancelling'].includes(job?.status)

async function read(url, signal) {
  const response = await fetch(url, { signal, cache: 'no-store' })
  if (response.status === 404 && url.startsWith('/api/jobs/')) return null
  if (!response.ok) throw new Error(String(response.status))
  return response.json()
}

export function createJobFeed() {
  const jobs = ref([])
  const selected = ref(null)
  const syncError = ref('')
  const page = ref(1)
  const pageSize = ref(10)
  const total = ref(0)
  let query = '', status = ''
  let selectedId = null
  let timer, controller, channel
  let mounted = false
  let failures = 0
  let needsDetail = false

  function pause() {
    clearTimeout(timer)
    controller?.abort()
    controller = null
  }

  // Each refresh owns both the list and the optional detail request. A user
  // action can supersede either, even if a late response ignores abort().
  async function refresh(forceDetail = true) {
    pause()
    needsDetail ||= forceDetail
    if (!mounted || document.hidden) return
    const current = new AbortController()
    controller = current
    const timeout = setTimeout(() => current.abort(), 10000)
    try {
      const params = new URLSearchParams({ page: page.value, page_size: pageSize.value })
      if (query) params.set('q', query)
      if (status) params.set('status', status)
      const data = await read('/api/jobs?' + params, current.signal)
      if (controller !== current) return
      const rows = [...data.active, ...data.items]
      page.value = data.page
      total.value = data.total
      jobs.value = rows
      if (!selectedId) {
        selectedId = rows.find(job => ['running', 'cancelling'].includes(job.status))?.id
          || rows.findLast(job => job.status === 'queued')?.id
      }
      const row = rows.find(job => job.id === selectedId)
      if (active(row) && row.progress) {
        selected.value = row
      } else if (selectedId && (needsDetail || !selected.value || active(selected.value))) {
        // Fetch the final report once, even when the job has left recent history.
        const detail = await read('/api/jobs/' + encodeURIComponent(selectedId), current.signal)
        if (controller !== current) return
        selected.value = detail
        if (!detail) selectedId = null
      }
      needsDetail = false
      failures = 0
      syncError.value = ''
    } catch {
      if (controller !== current) return
      failures++
      syncError.value = '任务同步失败，稍后自动重试。也可以点击刷新。'
    } finally {
      clearTimeout(timeout)
      if (controller === current) {
        controller = null
        if (failures || jobs.value.some(active) || active(selected.value)) {
          const delay = failures ? Math.min(30000, 2000 * 2 ** failures) : 2000
          timer = setTimeout(() => refresh(false), delay)
        }
      }
    }
  }

  function openJob(id) {
    if (selectedId !== id) selected.value = null
    selectedId = id
    return refresh()
  }

  function changeHistory(nextPage, size = pageSize.value, text = query, filter = status) {
    query = text.trim()
    status = filter
    page.value = nextPage
    pageSize.value = size
    return refresh(false)
  }

  async function changeJob(id, action) {
    const cancel = action === 'cancel'
    const response = await fetch('/api/jobs/' + encodeURIComponent(id) + (cancel ? '/cancel' : ''), {
      method: cancel ? 'POST' : 'DELETE'
    })
    const data = await response.json()
    if (response.ok && !cancel && selectedId === id) {
      selectedId = null
      selected.value = null
    }
    if (response.ok) notifyChange()
    await refresh()
    if (!response.ok) throw new Error(data.detail || '操作失败')
    return data
  }

  function onVisibility() {
    if (document.hidden) pause()
    else refresh()
  }

  function mount() {
    mounted = true
    document.addEventListener('visibilitychange', onVisibility)
    if (typeof BroadcastChannel !== 'undefined') {
      channel = new BroadcastChannel('webtest-jobs')
      channel.onmessage = () => refresh()
    }
    return refresh()
  }

  function unmount() {
    mounted = false
    pause()
    document.removeEventListener('visibilitychange', onVisibility)
    channel?.close()
    channel = null
  }

  function notifyChange() {
    channel?.postMessage('changed')
  }

  return { jobs, selected, syncError, mount, unmount, refresh, openJob, notifyChange,
    page, pageSize, total, changeHistory, changeJob }
}

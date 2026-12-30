<script setup>
import { computed, nextTick, onMounted, onUnmounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { createJobFeed } from './jobFeed.js'

const moduleOptions = [
  { id: 'sqli', label: 'SQL 注入', detail: '参数对照与数据库错误' },
  { id: 'xss', label: 'XSS', detail: '反射、DOM 与可验证的存储型' },
  { id: 'upload', label: '文件上传', detail: '无害标记文件验证' },
  { id: 'file_include', label: '文件包含／路径遍历', detail: '无害文件签名验证' },
  { id: 'auth', label: '认证安全', detail: '口令、易猜凭证与防猜测' },
  { id: 'info_leak', label: '信息泄漏', detail: '备份与版本库暴露' },
  { id: 'config', label: '配置弱项', detail: 'Cookie、响应头和 CORS' },
  { id: 'open_redirect', label: '开放重定向', detail: '跳转目标验证' },
]
const activeModules = new Set([
  'sqli', 'xss', 'upload', 'file_include', 'auth', 'info_leak', 'open_redirect'
])
const form = reactive({
  mode: 'url',
  url: '',
  source_dir: '',
  startup_mode: 'existing',
  startup_command: '',
  ready_url: '',
  algorithm: 'bfs',
  seed: null,
  max_pages: 20,
  max_requests: 1000,
  max_resource_requests: 200,
  module_request_limit: 40,
  module_request_limits: {},
  exploration_timeout_seconds: 60,
  module_timeout_seconds: 30,
  timeout_seconds: 180,
  request_delay_ms: 300,
  modules: [],
  coverage_report: '',
  backend_dir: '', backend_url: '', backend_command: '', backend_coverage: '',
  workflow: [],
  log_paths_text: '',
  login: {
    login_url: '', username: '', password: '',
    username_selector: '', password_selector: '',
    submit_selector: '', success_text: '',
    password_change_url: '', test_username: '', test_password: ''
  }
})
const authorization = reactive({
  basis: 'owner', details: '', allowed_origin: '',
  allowed_path_prefix: '/', acknowledged: false
})
const authorizationVisible = ref(false)
const loading = ref(false)
const feed = createJobFeed()
const { jobs, selected, syncError, openJob, page, pageSize, total } = feed
const running = computed(() => jobs.value.filter(job => ['running', 'cancelling'].includes(job.status)))
const queued = computed(() => jobs.value.filter(job => job.status === 'queued').reverse())
const history = computed(() => jobs.value.filter(job => ['completed', 'failed', 'cancelled'].includes(job.status)))
const search = ref('')
const statusFilter = ref('')
const busyIds = reactive(new Set())
const overview = ref(null)
const historyPanel = ref(null)
const applySearch = () => feed.changeHistory(1, pageSize.value, search.value, statusFilter.value)
const submittedAt = value => new Date(value).toLocaleString('zh-CN', { hour12: false })
const queueNumber = computed(() => queued.value.findIndex(job => job.id === selected.value?.id) + 1)

const targetUrl = computed(() => form.mode === 'url' ? form.url : form.ready_url)
const isPublic = computed(() => {
  try {
    const host = new URL(targetUrl.value).hostname.toLowerCase().replace(/[\[\]]/g, '')
    if (host === 'localhost' || host.endsWith('.localhost') || host === '::1') return false
    if (/^127\./.test(host) || /^10\./.test(host) || /^192\.168\./.test(host)) return false
    const m = host.match(/^172\.(\d+)\./)
    if (m && Number(m[1]) >= 16 && Number(m[1]) <= 31) return false
    return true
  } catch {
    return false
  }
})
const authNeeded = computed(() =>
  isPublic.value && form.modules.some(value => activeModules.has(value))
)
const phaseText = {
  queued: '排队中', running: '运行中', completed: '已完成', failed: '失败',
  cancelling: '取消中', cancelled: '已取消',
  starting: '启动目标', source_analysis: '分析源码',
  exploring: '探索页面', probing: '安全检测', reporting: '生成报告'
}
const statusText = value => phaseText[value] || value || '未开始'
const severityText = { high: '高', medium: '中', low: '低' }
const result = computed(() => selected.value?.result || {})
const visibleFindings = computed(() =>
  (result.value.findings || []).filter(item => !item.suppressed)
)
const suppressedFindings = computed(() =>
  (result.value.findings || []).filter(item => item.suppressed)
)

async function viewHistory(id) {
  await openJob(id)
  await nextTick()
  if (selected.value?.id === id) overview.value?.scrollIntoView({ block: 'start' })
}

async function manageJob(job, action) {
  if (busyIds.has(job.id)) return
  const deleting = action === 'delete'
  const verb = deleting ? '删除' : '取消'
  const hint = deleting
    ? '将永久删除这条历史及其报告、截图和任务日志。不会删除待测源码或其他任务。'
    : '排队任务会立即移出队列。正在执行的任务会停止后续操作，等待资源清理。'
  try {
    await ElMessageBox.confirm(hint + ' 目标为 ' + job.target,
      verb + '任务 #' + job.id.slice(0, 8) + '？', {
        confirmButtonText: '确认' + verb, cancelButtonText: '返回', type: 'warning'
      })
  } catch { return }
  busyIds.add(job.id)
  try {
    const data = await feed.changeJob(job.id, action)
    ElMessage.success(deleting ? '已删除任务及其文件'
      : data.status === 'cancelling' ? '已请求取消，正在清理资源' : '任务已取消')
  } catch (error) {
    ElMessage.error(error.message || verb + '失败')
  } finally {
    busyIds.delete(job.id)
  }
}

function payload() {
  const data = {
    mode: form.mode,
    algorithm: form.algorithm,
    seed: form.seed === null || form.seed === '' ? null : Number(form.seed),
    max_pages: Number(form.max_pages),
    max_requests: Number(form.max_requests),
    max_resource_requests: Number(form.max_resource_requests),
    module_request_limit: Number(form.module_request_limit),
    module_request_limits: Object.fromEntries(form.modules
      .filter(id => form.module_request_limits[id] != null)
      .map(id => [id, Number(form.module_request_limits[id])])),
    exploration_timeout_seconds: Number(form.exploration_timeout_seconds),
    module_timeout_seconds: Number(form.module_timeout_seconds),
    timeout_seconds: Number(form.timeout_seconds),
    request_delay_ms: Number(form.request_delay_ms),
    modules: [...form.modules],
  }
  if (form.mode === 'url') data.url = form.url.trim()
  else {
    data.source_dir = form.source_dir.trim()
    data.ready_url = form.ready_url.trim()
    data.startup_mode = form.startup_mode
    if (form.startup_mode === 'command') data.startup_command = form.startup_command.trim()
    if (form.coverage_report.trim()) data.coverage_report = form.coverage_report.trim()
    if (form.log_paths_text.trim()) {
      data.log_paths = form.log_paths_text.split(/[\n,;]/).map(s => s.trim()).filter(Boolean)
    }
  }
  const login = Object.fromEntries(
    Object.entries(form.login).filter(([, value]) => String(value).trim())
  )
  if (form.mode === 'source') {
    for (const name of ['backend_dir','backend_url','backend_command','backend_coverage']) {
      if (form[name].trim()) data[name] = form[name].trim()
    }
  }
  if (form.workflow.length) data.workflow = form.workflow
  if (Object.keys(login).length) data.login = login
  if (authNeeded.value) data.authorization = { ...authorization }
  return data
}

function validateBasics() {
  if (!targetUrl.value.trim()) {
    ElMessage.warning('请填写目标网址或就绪网址')
    return false
  }
  try {
    const u = new URL(targetUrl.value)
    if (!['http:', 'https:'].includes(u.protocol)) throw new Error()
  } catch {
    ElMessage.warning('目标必须是完整的 http:// 或 https:// 网址')
    return false
  }
  if (form.mode === 'source' && !form.source_dir.trim()) {
    ElMessage.warning('请选择或填写源码目录')
    return false
  }
  return true
}

async function begin() {
  if (!validateBasics()) return
  if (authNeeded.value) {
    try {
      const u = new URL(targetUrl.value)
      authorization.allowed_origin = u.origin
      authorization.allowed_path_prefix = '/'
      authorization.acknowledged = false
    } catch {}
    authorizationVisible.value = true
    return
  }
  await createJob()
}

async function createJob() {
  if (loading.value) return
  if (authNeeded.value &&
      (!authorization.acknowledged || authorization.details.trim().length < 8)) {
    ElMessage.warning('请填写授权依据并确认测试范围')
    return
  }
  loading.value = true
  try {
    const response = await fetch('/api/jobs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload())
    })
    const data = await response.json()
    if (!response.ok) {
      const message = Array.isArray(data.detail)
        ? data.detail.map(item => item.msg).join('，') : data.detail
      throw new Error(message)
    }
    authorizationVisible.value = false
    ElMessage.success('任务已创建')
    feed.notifyChange()
    openJob(data.id)
  } catch (error) {
    ElMessage.error(error.message || '创建任务失败')
  } finally {
    loading.value = false
  }
}

function reportUrl() {
  return selected.value ? '/api/jobs/' + selected.value.id + '/report' : '#'
}

function screenshotUrl(path) {
  return '/api/jobs/' + selected.value.id + '/artifact/' + path
}

async function markFalsePositive(finding) {
  if (!selected.value) return
  try {
    const response = await fetch(
      '/api/jobs/' + selected.value.id + '/findings/' + finding.id + '/suppress',
      { method: 'POST' }
    )
    if (!response.ok) throw new Error('标记失败')
    feed.notifyChange()
    await feed.refresh()
    ElMessage.success('已标记；后续相同目标与发现会自动隐藏')
  } catch (error) {
    ElMessage.error(error.message)
  }
}

async function restoreFinding(finding) {
  if (!selected.value) return
  try {
    const response = await fetch(
      '/api/jobs/' + selected.value.id + '/findings/' + finding.id + '/suppress',
      { method: 'DELETE' }
    )
    if (!response.ok) throw new Error('恢复失败')
    feed.notifyChange()
    await feed.refresh()
    ElMessage.success('已恢复发现')
  } catch (error) {
    ElMessage.error(error.message)
  }
}

onMounted(feed.mount)
onUnmounted(feed.unmount)
</script>

<template>
  <div class="app-shell">
    <header class="topbar">
      <div class="brand">
        <div class="brand-mark">W</div>
        <div>
          <strong>Web 自动化测试平台</strong>
          <span>本机运行 · 动态探索 · 可验证证据</span>
        </div>
      </div>
      <div class="topbar-right">
        <span class="online-dot"></span> 本地服务
      </div>
    </header>

    <main class="layout">
      <section class="left-panel">
        <div class="intro">
          <div class="eyebrow">新建任务</div>
          <h1>从目标到证据，<br />一步完成测试。</h1>
          <p>只输入网址即可执行页面探索与错误捕获。安全漏洞检测按需选择。</p>
        </div>

        <div class="panel-card">
          <div class="section-title"><span class="step">01</span><h2>选择目标</h2></div>
          <el-radio-group v-model="form.mode" class="mode-switch">
            <el-radio-button value="url">网址 · 黑盒</el-radio-button>
            <el-radio-button value="source">源码目录 · 白盒＋动态</el-radio-button>
          </el-radio-group>
          <div v-if="form.mode === 'url'" class="field-block">
            <label>目标网址</label>
            <el-input v-model="form.url" placeholder="http://127.0.0.1:8777/" clearable />
            <small>不选安全模块时，直接探索页面并捕获运行错误。</small>
          </div>
          <template v-else>
            <div class="field-block">
              <label>源码目录</label>
              <el-input v-model="form.source_dir" placeholder="D:\project\web-app" clearable />
            </div>
            <div class="field-block">
              <label>启动方式</label>
              <el-radio-group v-model="form.startup_mode">
                <el-radio value="existing">现有服务</el-radio>
                <el-radio value="auto">自动识别</el-radio>
                <el-radio value="command">手动命令</el-radio>
              </el-radio-group>
            </div>
            <div v-if="form.startup_mode === 'command'" class="field-block">
              <label>启动命令</label>
              <el-input v-model="form.startup_command" placeholder="python app.py" />
            </div>
            <div class="field-block">
              <label>就绪网址</label>
              <el-input v-model="form.ready_url" placeholder="http://127.0.0.1:8777/" clearable />
            </div>
            <div class="field-block">
              <label>前端覆盖率报告（可选）</label>
              <el-input v-model="form.coverage_report" placeholder="coverage.xml / lcov.info / JaCoCo XML" />
            </div>
            <div class="field-block"><label>后端覆盖率报告</label>
              <el-input v-model="form.backend_coverage" placeholder="后端 coverage.xml / LCOV / JaCoCo" />
            </div>
            <el-collapse class="advanced">
              <el-collapse-item title="联动后端 · 本机功能测试" name="backend">
                <p>先检查后端，再启动页面。使用现有后端时只填就绪网址。</p>
                <div class="field-block"><label>后端就绪网址</label><el-input v-model="form.backend_url" placeholder="http://127.0.0.1:5000/health" /></div>
                <div class="field-block"><label>后端工作目录</label><el-input v-model="form.backend_dir" placeholder="默认使用源码目录" /></div>
                <div class="field-block"><label>后端启动命令</label><el-input v-model="form.backend_command" placeholder="留空则连接现有服务" /></div>
              </el-collapse-item>
            </el-collapse>
            <div class="field-block">
              <label>目标日志文件（可选）</label>
              <el-input v-model="form.log_paths_text" placeholder="PHP、Java 或服务器日志路径；多个路径用逗号分隔" />
            </div>
          </template>
        </div>

        <div class="panel-card">
          <div class="section-title"><span class="step">02</span><h2>选择安全检测</h2></div>
          <p class="section-desc">每项独立开启；没有对应入口或证据不足时不会列为发现。</p>
          <el-checkbox-group v-model="form.modules" class="module-grid">
            <el-checkbox v-for="option in moduleOptions" :key="option.id"
              :value="option.id" class="module-option">
              <span class="module-name">{{ option.label }}</span>
              <span class="module-detail">{{ option.detail }}</span>
            </el-checkbox>
          </el-checkbox-group>
          <div v-if="authNeeded" class="risk-hint">
            当前为公开网址，所选模块包含主动探测。启动前需要确认授权与范围。
          </div>
        </div>

        <div class="panel-card">
          <div class="section-title"><span class="step">03</span><h2>运行参数</h2></div>
          <div class="settings-grid">
            <div class="field-block">
              <label>探索算法</label>
              <el-select v-model="form.algorithm">
                <el-option label="广度优先 BFS" value="bfs" />
                <el-option label="深度优先 DFS" value="dfs" />
                <el-option label="随机探索" value="random" />
              </el-select>
            </div>
            <div class="field-block">
              <label>随机种子</label>
              <el-input-number v-model="form.seed" :min="0" controls-position="right" />
            </div>
            <div class="field-block">
              <label>最多页面</label>
              <el-input-number v-model="form.max_pages" :min="1" :max="100" controls-position="right" />
            </div>
            <div class="field-block">
              <label>全局请求上限（次）</label>
              <el-input-number v-model="form.max_requests" :min="1" :max="10000" controls-position="right" />
            </div>
            <div class="field-block">
              <label>资源请求上限（次）</label>
              <el-input-number v-model="form.max_resource_requests" :min="0" :max="5000" controls-position="right" />
            </div>
            <div class="field-block">
              <label>每模块默认请求额度（次）</label>
              <el-input-number v-model="form.module_request_limit" :min="1" :max="1000" controls-position="right" />
            </div>
            <div class="field-block">
              <label>探索时间上限（秒）</label>
              <el-input-number v-model="form.exploration_timeout_seconds" :min="1" :max="1800" controls-position="right" />
            </div>
            <div class="field-block">
              <label>每模块时间上限（秒）</label>
              <el-input-number v-model="form.module_timeout_seconds" :min="1" :max="1800" controls-position="right" />
            </div>
            <div class="field-block">
              <label>任务总时间上限（秒）</label>
              <el-input-number v-model="form.timeout_seconds" :min="15" :max="1800" controls-position="right" />
            </div>
            <div class="field-block">
              <label>探测间隔（毫秒）</label>
              <el-input-number v-model="form.request_delay_ms" :min="0" :max="10000" controls-position="right" />
            </div>
          </div>
          <p class="section-desc">资源额度用完后继续探索页面；某模块用完额度后继续下一模块。全局请求或任务时间达到上限时结束任务。</p>
          <div v-if="form.modules.length" class="settings-grid">
            <div v-for="option in moduleOptions.filter(item => form.modules.includes(item.id))"
              :key="option.id" class="field-block">
              <label>{{ option.label }}请求额度（可单独设置）</label>
              <el-input-number v-model="form.module_request_limits[option.id]"
                :placeholder="String(form.module_request_limit)" :min="1" :max="1000"
                controls-position="right" />
            </div>
          </div>
          <el-collapse class="advanced">
            <el-collapse-item title="登录与专用测试账号（可选）" name="login">
              <div class="field-block"><label>用户名选择器（可选）</label><el-input v-model="form.login.username_selector" /></div>
              <div class="field-block"><label>密码选择器（可选）</label><el-input v-model="form.login.password_selector" /></div>
              <div class="field-block"><label>登录按钮选择器（可选）</label><el-input v-model="form.login.submit_selector" /></div>
              <div class="field-block"><label>登录网址</label><el-input v-model="form.login.login_url" placeholder="http://localhost/login.php" /></div>
              <div class="settings-grid">
                <div class="field-block"><label>登录用户名</label><el-input v-model="form.login.username" /></div>
                <div class="field-block"><label>登录密码</label><el-input v-model="form.login.password" type="password" show-password /></div>
                <div class="field-block"><label>专用测试账号</label><el-input v-model="form.login.test_username" /></div>
                <div class="field-block"><label>专用账号原密码</label><el-input v-model="form.login.test_password" type="password" show-password /></div>
              </div>
              <div class="field-block"><label>修改密码页面（可选）</label><el-input v-model="form.login.password_change_url" /></div>
              <div class="field-block"><label>登录成功特征文字（可选）</label><el-input v-model="form.login.success_text" /></div>
              <small>账号仅用于本次运行；密码不会写入任务记录或报告。认证探测只作用于专用测试账号。</small>
            </el-collapse-item>
          </el-collapse>
        </div>
        <div class="panel-card">
          <h3>业务流程</h3>
          <p class="quiet">本机普通功能测试专用。在首个页面加载后依次执行，失败即停止后续步骤。请使用测试数据。</p>
          <div v-for="(step,i) in form.workflow" :key="i" class="workflow-step">
            <el-select v-model="step.action" style="width: 92px">
              <el-option v-for="(label,key) in {visit:'访问',click:'点击',fill:'填写',expect:'断言'}" :key="key" :value="key" :label="label"/>
            </el-select>
            <el-input v-model="step.target" :placeholder="step.action === 'visit' ? '同站路径' : step.action === 'expect' ? '应显示的文字' : 'CSS 选择器'" />
            <el-input v-if="step.action === 'fill'" v-model="step.value" placeholder="表单内容"/>
            <el-button text @click="form.workflow.splice(i,1)">移除</el-button>
          </div>
          <el-button :disabled="form.workflow.length>=40" @click="form.workflow.push({action:'visit',target:'',value:''})">添加步骤</el-button>
        </div>
        <el-button type="primary" size="large" class="start-button" :loading="loading" @click="begin">
          开始测试 <span class="arrow">→</span>
        </el-button>
      </section>

      <section class="right-panel">
        <div ref="overview" class="overview-head">
          <div>
            <div class="eyebrow">运行概览</div>
            <h2>测试进度与发现</h2>
          </div>
          <div>
            <el-button text @click="historyPanel.scrollIntoView()">任务历史</el-button>
            <el-button text @click="feed.refresh()">刷新</el-button>
          </div>
        </div>
        <p v-if="syncError" class="error-box" role="alert">{{ syncError }}</p>
        <div v-if="running.length || queued.length" class="queue-panel">
          <p class="queue-summary">
            {{ running[0]?.status === 'cancelling' ? '取消中' : '运行中' }} {{ running.length }} · 排队中 {{ queued.length }} · 按提交顺序执行
          </p>
          <div class="queue-list">
            <div v-for="job in [...running, ...queued]" :key="job.id" class="job-row">
              <button class="history-item" :aria-pressed="selected?.id === job.id" @click="openJob(job.id)">
                <span class="history-status" :class="job.status"></span>
                <small>#{{ job.id.slice(0, 8) }}</small>
                <span class="history-target" :title="job.target">{{ job.target }}</span>
                <small>{{ statusText(job.status) }}</small>
              </button>
              <el-button text type="danger" size="small" :disabled="job.status === 'cancelling'"
                :loading="busyIds.has(job.id)" @click="manageJob(job, 'cancel')">取消</el-button>
            </div>
          </div>
        </div>
        <div v-if="selected" class="job-summary">
          <div class="summary-top">
            <span class="status-pill" :class="selected.status">{{ statusText(selected.status) }}</span>
            <span class="job-id">#{{ selected.id.slice(0, 8) }}</span>
          </div>
          <div class="job-target">{{ selected.target }}</div>
          <div class="metric-row">
            <div><strong>{{ selected.progress?.pages || result.pages?.length || 0 }}</strong><span>页面</span></div>
            <div><strong>{{ selected.progress?.requests || result.request_count || 0 }}</strong><span>请求</span></div>
            <div><strong>{{ selected.progress?.findings ?? visibleFindings.length }}</strong><span>发现</span></div>
          </div>
          <p v-if="selected.status === 'running'" class="phase">正在{{ statusText(selected.progress?.phase) }}…</p>
          <p v-if="queueNumber" class="phase">等待执行，排队第 {{ queueNumber }} 位</p>
          <p v-if="selected.status === 'cancelling'" class="phase">正在等待当前操作结束并清理资源…</p>
          <p v-if="selected.status === 'cancelled'" class="phase">任务已取消，保留最后记录的进度，未发布完整报告。</p>
          <p v-if="selected.error" class="error-box">{{ selected.error }}</p>
          <a v-if="selected.status === 'completed'" :href="reportUrl()" target="_blank" class="report-link">打开完整 HTML 报告 ↗</a>
        </div>
        <div v-else class="empty-current">
          <div class="empty-icon">⌁</div>
          <h3>{{ jobs.length ? '请选择任务查看详情' : '暂无任务' }}</h3>
          <p>可以从下方选择任务，或在左侧创建新任务。</p>
        </div>

        <template v-if="selected?.status === 'completed'">
          <div v-if="result.scope_summary" class="result-block">
            <h3>本次范围与限制</h3><p>{{ result.scope_summary }}</p>
            <p v-for="(v,k) in result.preflight" :key="k">{{ k }} · {{ v }}</p>
            <p v-for="(v,k) in result.coverage_by_side" :key="k">{{ k }}行覆盖率 · {{ v }}</p>
            <details v-if="result.trace?.length"><summary>页面、接口和日志时间线</summary>
              <p v-for="(row,i) in result.trace" :key="i" class="quiet">{{ row.join(' · ') }}</p>
            </details>
          </div>
          <p v-if="result.pages?.length === 0" class="error-box">
            {{ result.notes?.find(note => note.startsWith('未成功加载任何页面')) || '未成功加载任何页面，无法评估页面运行情况。' }}
          </p>
          <div v-if="result.request_usage?.module_counts" class="result-block">
            <div class="result-title"><h3>额度使用情况</h3></div>
            <p>全局 {{ result.request_usage.total }} / {{ result.request_usage.limit }} 次；
              资源 {{ result.request_usage.browser.resources }} / {{ result.request_usage.browser.resource_limit }} 次</p>
            <div v-for="option in moduleOptions.filter(item => result.modules?.includes(item.id))"
              :key="option.id" class="source-item">
              <strong>{{ option.label }}</strong>
              <span>{{ result.module_results?.[option.id]?.status === 'not_run' ? '未运行' :
                result.module_results?.[option.id]?.status === 'interrupted' ? '执行中断' :
                result.module_results?.[option.id]?.requests === 0 ? '未发出检测请求' : '执行结束' }}</span>
              <small>检测请求 {{ result.module_results?.[option.id]?.requests ?? 0 }} /
                {{ result.request_usage.module_limits?.[option.id] ?? '—' }}；
                {{ result.module_results?.[option.id]?.reason || '未记录影响执行的问题' }}</small>
            </div>
          </div>
          <div class="result-block">
            <div class="result-title"><h3>发现与待复核线索</h3><span>{{ visibleFindings.length }} 项</span></div>
            <div v-if="!visibleFindings.length" class="quiet">{{ result.pages?.length === 0 ? '页面测试未获得有效结果。' : '此次未得到证据充分的错误或漏洞。' }}</div>
            <el-collapse v-else>
              <el-collapse-item v-for="finding in visibleFindings" :key="finding.id"
                :name="finding.id">
                <template #title>
                  <div class="finding-heading">
                    <span class="severity" :class="finding.severity">{{ severityText[finding.severity] || finding.severity }}</span>
                    <strong>{{ finding.title }}</strong>
                    <small v-if="finding.confidence === 'suspected'">待复核</small>
                  </div>
                </template>
                <div class="finding-detail">
                  <div>{{ finding.url }}</div>
                  <div class="evidence">{{ JSON.stringify(finding.evidence, null, 2) }}</div>
                  <img v-if="finding.screenshot" :src="screenshotUrl(finding.screenshot)" alt="测试截图" />
                  <el-button size="small" text class="false-positive" @click="markFalsePositive(finding)">
                    标记误报
                  </el-button>
                </div>
              </el-collapse-item>
            </el-collapse>
            <div v-if="suppressedFindings.length" class="suppressed-note">
              已标记误报 {{ suppressedFindings.length }} 项，记录仍保留在完整报告中。
              <div v-for="finding in suppressedFindings" :key="finding.id">
                {{ finding.title }}
                <el-button size="small" text @click="restoreFinding(finding)">恢复</el-button>
              </div>
            </div>
          </div>
          <div v-if="result.static_analysis" class="result-block">
            <div class="result-title"><h3>源码分析候选位置</h3><span>{{ result.static_analysis.candidates?.length || 0 }} 处</span></div>
            <p class="quiet">这些位置尚不能单独证明漏洞，供复核动态发现时参考。</p>
            <div class="source-list">
              <div v-for="item in result.static_analysis.candidates?.slice(0, 30)"
                :key="item.file + item.line" class="source-item">
                <span>{{ item.language }}</span>
                <strong>{{ item.file }}:{{ item.line }}</strong>
                <small>{{ item.message }}</small>
              </div>
            </div>
          </div>
          <div v-if="result.coverage && !result.coverage_by_side" class="result-block">
            <div class="result-title"><h3>覆盖率</h3></div>
            <p>{{ result.coverage.status === 'available' ? result.coverage.line_rate + '% 行覆盖率' : result.coverage.reason }}</p>
          </div>
          <div class="result-block">
            <div class="result-title"><h3>探索时间线</h3><span>{{ result.events?.length || 0 }} 步</span></div>
            <div class="timeline">
              <div v-for="(event, index) in result.events?.slice(0, 40)" :key="index" class="event">
                <span class="event-number">{{ String(index + 1).padStart(2, '0') }}</span>
                <div><strong>{{ event.action }}</strong><small>{{ event.url || event.reason || event.message }}</small></div>
                <span>{{ event.result }}</span>
              </div>
            </div>
          </div>
        </template>

        <div ref="historyPanel" class="history">
          <div class="result-title"><h3>任务历史</h3><span>共 {{ total }} 条</span></div>
          <form class="history-tools" @submit.prevent="applySearch">
            <el-input v-model="search" clearable maxlength="300" placeholder="搜索网址或任务编号"
              aria-label="搜索网址或任务编号" @clear="applySearch" />
            <el-select v-model="statusFilter" aria-label="历史任务状态" @change="applySearch">
              <el-option label="全部状态" value="" />
              <el-option v-for="s in ['completed', 'failed', 'cancelled']" :key="s" :label="statusText(s)" :value="s" />
            </el-select>
            <el-button native-type="submit" type="primary" plain>搜索</el-button>
          </form>
          <div v-for="job in history" :key="job.id" class="job-row">
            <button class="history-item" :aria-pressed="selected?.id === job.id" @click="viewHistory(job.id)">
              <span class="history-status" :class="job.status"></span>
              <span class="history-target" :title="job.target">{{ job.target }}
                <small>#{{ job.id.slice(0, 8) }} · {{ submittedAt(job.created_at) }}</small>
              </span>
              <small>{{ statusText(job.status) }}</small>
            </button>
            <el-button text type="danger" size="small" :loading="busyIds.has(job.id)"
              @click="manageJob(job, 'delete')">删除</el-button>
          </div>
          <div v-if="!history.length" class="quiet">暂无符合条件的历史任务</div>
          <div class="history-pages">
            <el-select :model-value="pageSize" size="small" aria-label="每页条数"
              @change="size => feed.changeHistory(1, size)">
              <el-option v-for="size in [5, 10, 20, 50]" :key="size" :value="size" :label="size + ' 条/页'" />
            </el-select>
            <el-pagination small background layout="prev, pager, next" :pager-count="5"
              :total="total" :current-page="page" :page-size="pageSize"
              @update:current-page="n => feed.changeHistory(n)" />
          </div>
        </div>
      </section>
    </main>

    <el-dialog v-model="authorizationVisible" title="确认目标授权与测试范围" width="560px">
      <p class="dialog-lead">所选安全模块会向公开网址发送主动探测请求。请仅对你有权测试的目标运行，并填写授权依据。</p>
      <div class="field-block"><label>授权依据类型</label>
        <el-select v-model="authorization.basis">
          <el-option label="我拥有该站点" value="owner" />
          <el-option label="已取得明确书面授权" value="written_permission" />
          <el-option label="公开允许扫描的练习靶场" value="public_lab" />
        </el-select>
      </div>
      <div class="field-block"><label>授权说明或公开规则链接</label>
        <el-input v-model="authorization.details" type="textarea" :rows="3"
          placeholder="说明授权方、允许的测试类型和范围" />
      </div>
      <div class="settings-grid">
        <div class="field-block"><label>允许的站点</label><el-input v-model="authorization.allowed_origin" /></div>
        <div class="field-block"><label>允许的路径前缀</label><el-input v-model="authorization.allowed_path_prefix" /></div>
      </div>
      <el-checkbox v-model="authorization.acknowledged">
        我确认上述范围和依据真实有效，并同意按请求预算执行
      </el-checkbox>
      <template #footer>
        <el-button @click="authorizationVisible = false">返回</el-button>
        <el-button type="primary" :loading="loading" @click="createJob">确认并开始</el-button>
      </template>
    </el-dialog>
  </div>
</template>

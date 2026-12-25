<script setup>
import { onMounted, ref } from 'vue'
import { apiGet } from './api'
import TopologyView from './views/TopologyView.vue'
import MatrixView from './views/MatrixView.vue'
import AlgoLabView from './views/AlgoLabView.vue'
import LivePubView from './views/LivePubView.vue'

const activeTab = ref('topology')
const workMode = ref('isolated') // isolated | public | replay
const redact = ref(true)
const selectedScenario = ref('M37')
const focusedCaseId = ref('')
const health = ref(null)
const scenarios = ref([])
const loadErr = ref('')

const tabs = [
  { id: 'topology', label: '01 多入口拓扑态势' },
  { id: 'matrix', label: '02 E/P/O 差分矩阵' },
  { id: 'algo', label: '03 WG-2Phase 算法实验室' },
  { id: 'live', label: '04 SSE 演练与公网实测' }
]

async function boot() {
  try {
    const [h, sc] = await Promise.all([apiGet('/api/health'), apiGet('/api/scenarios')])
    health.value = h
    scenarios.value = sc.scenarios || []
    if (scenarios.value.length && !scenarios.value.some(s => s.scenario_id === selectedScenario.value)) {
      selectedScenario.value = scenarios.value[0].scenario_id
    }
    loadErr.value = ''
  } catch (e) {
    loadErr.value = e.message
  }
}

function handleModeClick(m) {
  workMode.value = m
  if (m === 'public') activeTab.value = 'live'
}

function handleInspectCase(payload) {
  focusedCaseId.value = payload?.caseId || ''
  activeTab.value = 'matrix'
}

onMounted(boot)
</script>

<template>
  <div class="shell">
    <header class="header">
      <div class="brand-wrap">
        <div class="brand-mark">PG</div>
        <div>
          <div class="brand-name">PathGuard Workbench</div>
          <div class="brand-tag">多入口访问控制意图差分验证系统 · J01155</div>
        </div>
      </div>

      <nav class="nav-tabs">
        <button
          v-for="t in tabs"
          :key="t.id"
          class="tab-btn"
          :class="{ active: activeTab === t.id }"
          @click="activeTab = t.id"
        >
          {{ t.label }}
        </button>
      </nav>

      <div class="header-controls">
        <div class="seg-group" title="切换工作域与离线回放模式">
          <button :class="{ active: workMode === 'isolated' }" @click="handleModeClick('isolated')">隔离实测</button>
          <button :class="{ active: workMode === 'public' }" @click="handleModeClick('public')">真实公网</button>
          <button :class="{ active: workMode === 'replay' }" @click="handleModeClick('replay')">离线回放</button>
        </div>

        <button class="redact-btn" :class="{ on: redact }" @click="redact = !redact">
          <span>{{ redact ? '● 脱敏已开启' : '○ 脱敏已关闭' }}</span>
        </button>
      </div>
    </header>

    <main class="workspace">
      <div v-if="loadErr" class="panel" style="border-color: var(--leak); background: var(--leak-bg); color: var(--leak);">
        后端连接异常：{{ loadErr }}
      </div>

      <TopologyView
        v-if="activeTab === 'topology'"
        :scenarios="scenarios"
        v-model:scenarioId="selectedScenario"
        :intent-meta="health?.intent_meta"
        :redact="redact"
        @open-matrix="focusedCaseId = ''; activeTab = 'matrix'"
        @inspect-case="handleInspectCase"
      />
      <MatrixView
        v-else-if="activeTab === 'matrix'"
        :scenarios="scenarios"
        v-model:scenarioId="selectedScenario"
        :focus-case-id="focusedCaseId"
        :intent-meta="health?.intent_meta"
        :redact="redact"
      />
      <AlgoLabView
        v-else-if="activeTab === 'algo'"
      />
      <LivePubView
        v-else-if="activeTab === 'live'"
        :scenarios="scenarios"
        :work-mode="workMode"
        :live-lab-enabled="Boolean(health?.live_lab_enabled)"
        :redact="redact"
      />
    </main>

    <footer class="footer-bar">
      <span>监听端点：<strong class="mono">{{ health?.bind || '127.0.0.1:8001' }}</strong>（仅本机 SSH 转发访问，不暴露公网端口）</span>
      <span v-if="health?.manifest?.total_probes">
        已冻结隔离实测：<strong class="mono">{{ health.manifest.total_probes }}</strong> 次探测 ·
        控制组误报率 <strong class="mono">{{ (health.manifest.control_fpr * 100).toFixed(1) }}%</strong>
      </span>
    </footer>
  </div>
</template>

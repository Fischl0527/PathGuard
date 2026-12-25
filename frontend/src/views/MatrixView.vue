<script setup>
import { computed, ref, watch } from 'vue'
import { apiGet, diffBadge } from '../api'
import EvidencePane from '../components/EvidencePane.vue'

const props = defineProps({
  scenarios: { type: Array, default: () => [] },
  scenarioId: { type: String, default: 'M37' },
  focusCaseId: { type: String, default: '' },
  intentMeta: { type: Object, default: null },
  redact: { type: Boolean, default: true }
})
const emit = defineEmits(['update:scenarioId'])

const detail = ref(null)
const ablation = ref('full_evidence')
const filterDualOnly = ref(false)
const filterBypassOnly = ref(false)
const selectedRec = ref(null)

const loadError = ref('')
let generation = 0

async function load() {
  const request = ++generation
  loadError.value = ''
  detail.value = selectedRec.value = null
  if (!props.scenarioId) return
  try {
    const data = await apiGet(`/api/scenario/${props.scenarioId}?redact=${props.redact}&ablation=${ablation.value}`)
    if (request !== generation) return
    const recs = data.records || []
    const focused = recs.find(r => r.case_id === props.focusCaseId)
    selectedRec.value = focused || recs.find(r => r.diff_status !== 'CONFORMANT') || recs[0] || null
    detail.value = data
  } catch {
    if (request === generation) loadError.value = `场景 ${props.scenarioId} 加载失败，请检查工作台服务或归档文件。`
  }
}

watch(() => [props.scenarioId, props.redact, ablation.value], load, { immediate: true })
watch(() => props.focusCaseId, cid => {
  if (!cid || !detail.value?.records) return
  const found = detail.value.records.find(r => r.case_id === cid)
  if (found) selectedRec.value = found
})

const rows = computed(() => {
  const recs = detail.value?.records || []
  const divKeys = new Set(detail.value?.summary?.divergent_pair_keys || [])
  const grouped = new Map()
  for (const r of recs) {
    const rowKey = `${r.source_id}|${r.ingress}|${r.ip_family}`
    if (!grouped.has(rowKey)) {
      grouped.set(rowKey, {
        rowKey,
        role: r.source_id,
        ingress: r.ingress,
        family: r.ip_family,
        cells: {}
      })
    }
    grouped.get(rowKey).cells[r.service_id] = r
  }

  let list = Array.from(grouped.values())
  if (filterDualOnly.value) {
    list = list.filter(row =>
      ['public', 'backend', 'admin'].some(svc => divKeys.has(`${row.role}:${row.ingress}:${svc}`))
    )
  }
  if (filterBypassOnly.value) {
    list = list.filter(row =>
      Object.values(row.cells).some(r => r.diff_status === 'RUNTIME_BYPASS' || r.diff_status === 'INTENT_LEAK')
    )
  }
  return list
})

const totalMatrixCases = computed(
  () => detail.value?.summary?.total_records ?? props.intentMeta?.candidate_case_count ?? '—'
)

function svcHeader(id) {
  const found = (props.intentMeta?.services || []).find(s => s.id === id)
  return found?.port ? `${id} (:${found.port})` : id
}
</script>

<template>
  <div class="split-2">
    <div class="panel">
      <div class="panel-head">
        <h2 class="panel-title">{{ totalMatrixCases }} 组合 E / P / O 三方差分矩阵</h2>
        <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center;">
          <select class="select mono" :value="scenarioId" @change="emit('update:scenarioId', $event.target.value)">
            <option v-for="s in scenarios" :key="s.scenario_id" :value="s.scenario_id">
              {{ s.scenario_id }} · {{ s.fault_class }}
            </option>
          </select>
          <select class="select" v-model="ablation" title="诊断证据消融模式">
            <option value="full_evidence">完整跨层证据</option>
            <option value="client_plus_config">客户端 + 配置快照</option>
            <option value="client_only">仅客户端观测</option>
          </select>
        </div>
      </div>

      <div style="display: flex; gap: 14px; flex-wrap: wrap; margin-bottom: 12px; font-size: 12px;">
        <label style="display: flex; align-items: center; gap: 5px; cursor: pointer;">
          <input type="checkbox" v-model="filterDualOnly" /> 仅高亮 IPv4/IPv6 双栈不一致行
        </label>
        <label style="display: flex; align-items: center; gap: 5px; cursor: pointer;">
          <input type="checkbox" v-model="filterBypassOnly" /> 仅显示高危越权 / 运行态绕过行
        </label>
      </div>

      <p v-if="loadError" role="alert">
        {{ loadError }}
        <button type="button" class="btn" @click="load">重试</button>
      </p>
      <div v-else style="overflow-x: auto;">
        <table>
          <thead>
            <tr>
              <th>角色 · 入口 · 协议族</th>
              <th style="text-align: center;">{{ svcHeader('public') }}</th>
              <th style="text-align: center;">{{ svcHeader('backend') }}</th>
              <th style="text-align: center;">{{ svcHeader('admin') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in rows" :key="row.rowKey">
              <td>
                <div class="mono" style="font-weight: 700;">{{ row.role }}</div>
                <div style="display: flex; gap: 6px; margin-top: 2px;">
                  <span class="pill st-unk">{{ row.ingress }}</span>
                  <span class="pill" :style="{ background: row.family === 'ipv6' ? 'var(--indigo-soft)' : 'var(--teal-soft)', color: row.family === 'ipv6' ? 'var(--indigo)' : 'var(--teal-dark)' }">
                    {{ row.family.toUpperCase() }}
                  </span>
                </div>
              </td>
              <td v-for="svc in ['public', 'backend', 'admin']" :key="svc" style="text-align: center;">
                <button
                  v-if="row.cells[svc]"
                  @click="selectedRec = row.cells[svc]"
                  class="pill"
                  :class="diffBadge(row.cells[svc].diff_status).cls"
                  :style="{
                    cursor: 'pointer',
                    width: '100%',
                    justifyContent: 'center',
                    padding: '7px 6px',
                    outline: selectedRec?.case_id === row.cells[svc].case_id ? '2px solid var(--ink)' : 'none'
                  }"
                >
                  <span>{{ diffBadge(row.cells[svc].diff_status).sym }} {{ row.cells[svc].observed === 'DENY_EVIDENCED' ? 'DENY' : row.cells[svc].observed }}</span>
                </button>
                <div v-if="row.cells[svc]" class="mono" style="font-size: 10px; color: var(--ink-muted); margin-top: 2px;">
                  E={{ row.cells[svc].expected }} · P={{ row.cells[svc].predicted }}
                </div>
              </td>
            </tr>
            <tr v-if="!rows.length">
              <td colspan="4" style="text-align: center; color: var(--ink-muted); padding: 24px;">当前筛选条件下无匹配行。</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <EvidencePane
      :record="selectedRec"
      :diagnosis="detail?.diagnosis"
      :counter-hits="detail?.counter_hits || []"
      :service-binds="detail?.service_binds || {}"
    />
  </div>
</template>

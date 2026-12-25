<script setup>
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import * as echarts from 'echarts'
import { apiGet } from '../api'
import { positiveCount, readMasking, readPairedPlan } from '../pairedMetrics.js'

const metrics = ref(null)
const extData = ref(null)
const pfData = ref(null)
const splitMode = ref('strat_4fold_unit_135')
const loadErr = ref('')
const pfErr = ref('')

// Interactive budget selection sandbox state
const sbBudget = ref(60)
const sbAlgo = ref('WG-2Phase')
const sbCostMode = ref('unit')
const sbFold = ref(0)
const sbResult = ref(null)
const sbLoading = ref(false)
const sbErr = ref('')

async function loadSandbox() {
  sbLoading.value = true
  sbErr.value = ''
  try {
    const b = (sbBudget.value / 100).toFixed(2)
    sbResult.value = await apiGet(
      `/api/select?budget=${b}&cost_mode=${encodeURIComponent(sbCostMode.value)}&algo=${encodeURIComponent(sbAlgo.value)}&fold=${sbFold.value}`
    )
  } catch (e) {
    sbResult.value = null
    sbErr.value = e?.message || '选测接口暂不可用'
  } finally {
    sbLoading.value = false
  }
}

const curveEl = ref(null)
const invEl = ref(null)
const diagEl = ref(null)
let charts = []

const wbMeta = computed(() => metrics.value?.workbench_meta || {})
const cvFoldsCount = computed(() => wbMeta.value?.cv_folds ?? sbResult.value?.fold_count ?? null)
const candidateCaseCount = computed(() => sbResult.value?.total_cases ?? wbMeta.value?.candidate_case_count ?? null)
const riskWeightsStr = computed(() => {
  const rw = wbMeta.value?.risk_weights
  if (!rw || !Object.keys(rw).length) return ''
  return `${rw.public ?? '—'}:${rw.backend ?? '—'}:${rw.admin ?? '—'}`
})

const splitOptions = computed(() => {
  const k = cvFoldsCount.value
  const kLabel = k != null ? `${k} 折` : '多折'
  const wLabel = riskWeightsStr.value ? ` (权重 ${riskWeightsStr.value})` : ''
  const avail = metrics.value?.rq2_selection || {}
  const all = [
    { id: 'strat_4fold_unit_135', label: `${kLabel}分层 CV · 次数预算${wLabel}` },
    { id: 'loco_unseen_unit_135', label: `LOCO 未见变异类 · 次数预算${wLabel}` },
    { id: 'strat_4fold_unit_123', label: '权重敏感性对照 · 次数预算' },
    { id: 'strat_4fold_raw_ms', label: '时间预算 · 原始毫秒成本 (超时倒挂)' },
    { id: 'strat_4fold_log_ms', label: '时间预算 · 对数压缩成本 (c_log 修正)' }
  ]
  return Object.keys(avail).length ? all.filter(o => avail[o.id]) : all
})

const currentTable = computed(() => metrics.value?.rq2_selection?.[splitMode.value] || null)

const seriesCatalog = computed(() => {
  const seedCnt = wbMeta.value?.random_seeds_count
  const randomLabel = seedCnt != null ? `Random (${seedCnt} 种子均值)` : 'Random (多种子均值)'
  return [
    { key: 'WG-2Phase', name: 'WG-2Phase (完整两阶段)', color: '#a84314', width: 3.2, dash: 'solid' },
    { key: 'Orig-WG+RiskFill', name: 'Orig-WG + RiskFill', color: '#2e6b4e', width: 2.2, dash: 'dashdot' },
    { key: 'Orig-WG+RandFill', name: 'Orig-WG + RandFill', color: '#7d4674', width: 2.0, dash: 'dotted' },
    { key: 'WG-NoPrior', name: 'WG-NoPrior (仅衰减)', color: '#2d5986', width: 1.8, dash: 'dashed' },
    { key: 'WG-NoDecay', name: 'WG-NoDecay (仅先验)', color: '#5b7a3e', width: 1.8, dash: 'dotted' },
    { key: 'Orig-WG', name: 'Orig-WG (原版 1-Cover)', color: '#9e1f1f', width: 2.2, dash: 'dashed' },
    { key: 'Greedy', name: 'Greedy (无权贪心)', color: '#4a6b82', width: 1.8, dash: 'solid' },
    { key: 'Fixed', name: 'Fixed (静态风险排序)', color: '#8f6300', width: 1.8, dash: 'solid' },
    { key: 'Random', name: randomLabel, color: '#706058', width: 1.6, dash: 'dotted' },
    { key: 'IPv4-Single', name: 'IPv4-Single (单栈单入口)', color: '#9c8d84', width: 1.5, dash: 'dotted' }
  ]
})

const activePlottedSeries = computed(() => {
  if (!currentTable.value) return []
  const firstBudget = Object.values(currentTable.value)[0] || {}
  return seriesCatalog.value.filter(s => firstBudget[s.key] != null)
})

const baselineAlgoCount = computed(() =>
  activePlottedSeries.value.filter(s => s.key !== 'WG-2Phase').length
)

const foldOptions = computed(() => {
  const n = cvFoldsCount.value || 0
  return Array.from({ length: n }, (_, i) => i)
})

const pfAudit = computed(() => pfData.value?.paired_recovery_audit)
const pfPlanSum = computed(() => readPairedPlan(pfAudit.value?.paired_plan_summary))
const pfTrials = computed(() => pfAudit.value?.combined_masking?.total_trials)
const maskingCards = computed(() => [
  { id: 'single', label: '单条缺失补测', data: readMasking(pfAudit.value?.masking_single_loss) },
  { id: 'double', label: '双条缺失补测', data: readMasking(pfAudit.value?.masking_double_loss) }
])
const pfSplit = computed(() => pfData.value?.split_stability_1000 || null)
const pfBench = computed(() => pfData.value?.followup_bench_20261225 || null)
const pfAbba = computed(() => pfData.value?.monitor_abba_20261225 || null)
const pfPeak = computed(() => pfData.value?.order_peak_20261225 || null)
const pfSum = computed(() => pfData.value?.summary || {})

const pairedAllMatch = computed(() => {
  const plan = pfPlanSum.value
  return plan != null && plan.paired_exact_18_count === plan.distinct_paired_solutions
})

function fmtNum(val, digits = 2) {
  if (val == null || Number.isNaN(Number(val)) || !Number.isFinite(Number(val))) return '—'
  return Number(val).toFixed(digits)
}

function fmtPct(ratio, digits = 1) {
  if (ratio == null || Number.isNaN(Number(ratio)) || !Number.isFinite(Number(ratio))) return '—'
  return `${(Number(ratio) * 100).toFixed(digits)}%`
}

// Diagnostics / retest / resource summaries from backend
const extWb = computed(() => extData.value?.workbench_summary || {})
const perfSum = computed(() => extWb.value?.perf_summary || null)
const retestSum = computed(() => extWb.value?.retest_summary || null)
const extPlanSum = computed(() => extWb.value?.extended_summary || {})

const perfContainers = computed(() => extData.value?.perf?.container_stats_active || extData.value?.perf?.container_stats_idle || [])

function orderPlanLabel(key) {
  const rs = retestSum.value
  if (key === 'main') return `${rs?.main_cases ?? '—'} 项全测`
  if (key === 'short') return `${rs?.short_cases ?? '—'} 项均分`
  if (key === 'balanced') return `${rs?.balanced_cases ?? '—'} 项按量`
  return key
}

const rq1Cards = computed(() => {
  const rq1 = metrics.value?.rq1_multi_ingress
  const mf = metrics.value?.manifest
  if (!rq1) return null
  return {
    v4: rq1.ipv4_single_ingress_9,
    ds: rq1.dualstack_single_ingress_18,
    full: rq1.dualstack_multi_ingress_36,
    manifest: mf
  }
})

function disposeCharts() {
  for (const c of charts) c.dispose()
  charts = []
}

function renderAll() {
  if (!metrics.value) return
  disposeCharts()

  // 1. RQ2 Budget curves
  if (curveEl.value && currentTable.value && activePlottedSeries.value.length) {
    const ch = echarts.init(curveEl.value)
    const budgets = Object.keys(currentTable.value)
    ch.setOption({
      tooltip: { trigger: 'axis' },
      legend: { bottom: 0, textStyle: { fontSize: 11 } },
      grid: { top: 24, left: 48, right: 20, bottom: 56 },
      xAxis: { type: 'category', data: budgets, name: '预算占比' },
      yAxis: { type: 'value', min: 0, max: 1.05, name: '加权检出率' },
      series: activePlottedSeries.value.map(m => ({
        name: m.name,
        type: 'line',
        smooth: false,
        symbolSize: 7,
        lineStyle: { color: m.color, width: m.width, type: m.dash },
        itemStyle: { color: m.color },
        data: budgets.map(b => currentTable.value[b]?.[m.key]?.weighted_recall ?? null)
      }))
    })
    charts.push(ch)
  }

  // 2. Timeout Cost Inversion vs Log Cost
  const inv = metrics.value?.rq2_selection?.timeout_inversion
  if (invEl.value && inv) {
    const ch = echarts.init(invEl.value)
    const rw = wbMeta.value?.risk_weights || {}
    const pubLbl = rw.public != null ? `Public ALLOW (w=${rw.public})` : 'Public ALLOW'
    const admLbl = rw.admin != null ? `Admin DENY DROP (w=${rw.admin})` : 'Admin DENY DROP'
    ch.setOption({
      tooltip: { trigger: 'axis' },
      legend: { bottom: 0 },
      grid: { top: 24, left: 52, right: 20, bottom: 44 },
      xAxis: { type: 'category', data: [pubLbl, admLbl] },
      yAxis: { type: 'value', name: '单位代价风险得分' },
      series: [
        {
          name: '原始毫秒成本 (倒挂)',
          type: 'bar',
          itemStyle: { color: '#9e1f1f' },
          data: [inv.raw_pub_allow_ratio, inv.raw_adm_deny_ratio]
        },
        {
          name: '对数压缩成本 c_log (恢复排序)',
          type: 'bar',
          itemStyle: { color: '#a84314' },
          data: [inv.log_pub_allow_ratio, inv.log_adm_deny_ratio]
        }
      ]
    })
    charts.push(ch)
  }

  // 3. RQ3 Diagnosis Ablation
  const ab = metrics.value?.rq3_diagnosis?.ablation_summary
  if (diagEl.value && ab) {
    const ch = echarts.init(diagEl.value)
    const modes = ['client_only', 'client_plus_config', 'full_evidence']
    const labels = ['仅客户端观测', '客户端 + 配置快照', '完整跨层证据 (含日志/counter)']
    ch.setOption({
      tooltip: { trigger: 'axis' },
      legend: { bottom: 0 },
      grid: { top: 24, left: 48, right: 20, bottom: 44 },
      xAxis: { type: 'category', data: labels },
      yAxis: { type: 'value', min: 0, max: 1.05, name: '比例' },
      series: [
        {
          name: 'Top-1 定位准确率',
          type: 'bar',
          itemStyle: { color: '#a84314' },
          data: modes.map(m => ab[m]?.top1_all ?? null)
        },
        {
          name: 'Top-3 定位准确率',
          type: 'bar',
          itemStyle: { color: '#2d5986' },
          data: modes.map(m => ab[m]?.top3_all ?? null)
        },
        {
          name: '证据不足弃权率',
          type: 'bar',
          itemStyle: { color: '#8f6300' },
          data: modes.map(m => ab[m]?.abstain_rate ?? null)
        }
      ]
    })
    charts.push(ch)
  }
}

function onResize() {
  for (const c of charts) c.resize()
}

onMounted(async () => {
  const [mRes, exRes, pfRes] = await Promise.allSettled([
    apiGet('/api/metrics'),
    apiGet('/api/diagnostics/ext'),
    apiGet('/api/paired-followup')
  ])
  if (mRes.status === 'fulfilled') {
    metrics.value = mRes.value
  } else {
    loadErr.value = `核心指标加载失败：${mRes.reason?.message || '未知错误'}`
  }
  if (exRes.status === 'fulfilled') {
    extData.value = exRes.value
  }
  if (pfRes.status === 'fulfilled') {
    pfData.value = pfRes.value
  } else {
    pfErr.value = `配对补测复算接口加载失败：${pfRes.reason?.message || '暂无数据'}`
  }
  await loadSandbox()
  await nextTick()
  renderAll()
  window.addEventListener('resize', onResize)
})

watch([sbBudget, sbAlgo, sbCostMode, sbFold], loadSandbox)

watch(splitMode, async () => {
  await nextTick()
  renderAll()
})

onUnmounted(() => {
  window.removeEventListener('resize', onResize)
  disposeCharts()
})
</script>

<template>
  <div style="display: flex; flex-direction: column; gap: 16px;">
    <div v-if="loadErr" class="panel" style="color: var(--leak);">{{ loadErr }}</div>

    <div class="ribbon" v-if="rq1Cards">
      <div class="stat-tile">
        <div class="stat-label">IPv4 单入口加权检出 (RQ1)</div>
        <div class="stat-val" style="color: var(--leak);">
          {{ fmtPct(rq1Cards.v4?.weighted_recall, 1) }}
        </div>
        <div class="stat-sub">仅测 {{ rq1Cards.v4?.n_tests ?? '—' }} 组直连 IPv4 组合</div>
      </div>
      <div class="stat-tile">
        <div class="stat-label">双栈单入口加权检出 (RQ1)</div>
        <div class="stat-val" style="color: var(--indigo);">
          {{ fmtPct(rq1Cards.ds?.weighted_recall, 1) }}
        </div>
        <div class="stat-sub">补齐 IPv6 后（{{ rq1Cards.ds?.n_tests ?? '—' }} 组直连）</div>
      </div>
      <div class="stat-tile">
        <div class="stat-label">完整多入口双栈检出 (RQ1)</div>
        <div class="stat-val" style="color: var(--ok);">
          {{ fmtPct(rq1Cards.full?.weighted_recall, 1) }}
        </div>
        <div class="stat-sub">
          {{ rq1Cards.full?.n_tests ?? '—' }} 组合覆盖
          {{ rq1Cards.manifest?.detectable_mutations ?? '—' }}/{{ rq1Cards.manifest?.mutation_instances ?? '—' }} 变异
        </div>
      </div>
      <div class="stat-tile">
        <div class="stat-label">实测超时成本倒挂倍数 (RQ2)</div>
        <div class="stat-val" style="color: var(--bypass);">
          {{ metrics.rq2_selection?.timeout_inversion?.inversion_factor != null ? `${metrics.rq2_selection.timeout_inversion.inversion_factor}x` : '—' }}
        </div>
        <div class="stat-sub">
          ALLOW {{ metrics.rq2_selection?.timeout_inversion?.median_allow_ms ?? '—' }}ms vs DROP {{ metrics.rq2_selection?.timeout_inversion?.median_direct_deny_drop_ms ?? '—' }}ms
        </div>
      </div>
      <div class="stat-tile">
        <div class="stat-label">完整跨层证据 Top-1 (RQ3)</div>
        <div class="stat-val" style="color: var(--teal-dark);">
          {{ fmtPct(metrics.rq3_diagnosis?.ablation_summary?.full_evidence?.top1_all, 1) }}
        </div>
        <div class="stat-sub">
          仅客户端仅 {{ fmtPct(metrics.rq3_diagnosis?.ablation_summary?.client_only?.top1_all, 1) }}
        </div>
      </div>
    </div>

    <div class="panel" v-if="metrics">
      <div class="panel-head">
        <h2 class="panel-title">
          RQ2：预算约束测试选择算法对比（WG-2Phase vs {{ baselineAlgoCount || '—' }} 组对照）
        </h2>
        <select class="select" v-model="splitMode">
          <option v-for="o in splitOptions" :key="o.id" :value="o.id">{{ o.label }}</option>
        </select>
      </div>
      <div ref="curveEl" class="chart-lg"></div>
    </div>

    <div class="split-even" v-if="metrics">
      <div class="panel">
        <div class="panel-head">
          <h3 class="panel-title">时间预算超时成本倒挂与对数代价修正</h3>
        </div>
        <div ref="invEl" class="chart-md"></div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <h3 class="panel-title">RQ3：跨层证据辅助错误定位三组消融</h3>
        </div>
        <div ref="diagEl" class="chart-md"></div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h3 class="panel-title">
            交互式预算选测沙箱（实时在 {{ cvFoldsCount ?? '—' }} 折开发集选测并在保留评估集打分）
          </h3>
          <div style="font-size: 12px; color: var(--ink-muted); margin-top: 2px;">
            拖动预算滑块或切换算法与代价模式，实时观察 {{ candidateCaseCount ?? '—' }} 个候选探测用例的选中顺序与高危故障拦截表现
          </div>
        </div>
        <div style="display: flex; gap: 10px; flex-wrap: wrap; align-items: center;">
          <label class="mono" style="font-size: 12px; display: flex; align-items: center; gap: 6px;">
            预算 {{ sbBudget }}%
            <input type="range" min="20" max="100" step="10" v-model.number="sbBudget" style="width: 110px; accent-color: var(--teal);" />
          </label>
          <select class="select mono" v-model="sbAlgo">
            <option value="WG-2Phase">WG-2Phase</option>
            <option value="Orig-WG+RiskFill">Orig-WG+RiskFill</option>
            <option value="Orig-WG">Orig-WG</option>
            <option value="Greedy">Greedy</option>
            <option value="Fixed">Fixed</option>
          </select>
          <select class="select mono" v-model="sbCostMode">
            <option value="unit">次数预算 (unit)</option>
            <option value="log_ms">对数耗时 (log_ms)</option>
            <option value="raw_ms">原始耗时 (raw_ms)</option>
          </select>
          <select class="select mono" v-model.number="sbFold" v-if="foldOptions.length">
            <option v-for="f in foldOptions" :key="f" :value="f">Fold {{ f }}</option>
          </select>
        </div>
      </div>

      <div v-if="sbErr" style="color: var(--leak); font-size: 12px; padding: 8px 0;">{{ sbErr }}</div>
      <div v-else-if="sbResult" style="display: flex; flex-direction: column; gap: 12px;">
        <div class="ribbon">
          <div class="stat-tile">
            <div class="stat-label">选中探测用例</div>
            <div class="stat-val" style="color: var(--teal-dark);">
              {{ sbResult.selected_count }} / {{ sbResult.total_cases ?? sbResult.cases?.length ?? '—' }}
            </div>
            <div class="stat-sub">预算上限 {{ sbResult.budget_limit }} · 实耗 {{ sbResult.estimated_cost }}</div>
          </div>
          <div class="stat-tile">
            <div class="stat-label">保留折风险加权检出率</div>
            <div class="stat-val" :style="{ color: sbResult.eval_metrics.weighted_recall >= 0.8 ? 'var(--ok)' : 'var(--fdeny)' }">
              {{ fmtPct(sbResult.eval_metrics?.weighted_recall, 1) }}
            </div>
            <div class="stat-sub">未加权检出 {{ fmtPct(sbResult.eval_metrics?.unweighted_recall, 1) }}</div>
          </div>
          <div class="stat-tile">
            <div class="stat-label">保留折检出变异数</div>
            <div class="stat-val" style="color: var(--indigo);">
              {{ sbResult.detected_faults.length }} / {{ sbResult.eval_fault_total }}
            </div>
            <div class="stat-sub">漏检：{{ sbResult.missed_faults.join(', ') || '无' }}</div>
          </div>
          <div class="stat-tile">
            <div class="stat-label">保留折实测总耗时</div>
            <div class="stat-val" style="font-size: 20px; margin-top: 4px;">
              {{ sbResult.eval_metrics.actual_ms }} ms
            </div>
            <div class="stat-sub">{{ sbLoading ? '计算中...' : `${sbAlgo} · ${sbCostMode}` }}</div>
          </div>
        </div>

        <div style="display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 6px;">
          <div
            v-for="c in sbResult.cases"
            :key="c.case_id"
            style="padding: 6px 8px; border-radius: 7px; font-size: 11px; border: 1px solid;"
            :style="{
              background: c.selected ? '#fbefe0' : '#fcf9f4',
              borderColor: c.selected ? '#a84314' : 'var(--line)',
              opacity: c.selected ? 1 : 0.55
            }"
          >
            <div style="display: flex; justify-content: space-between; align-items: center;">
              <strong class="mono" :style="{ color: c.selected ? 'var(--teal-dark)' : 'var(--ink-muted)' }">
                {{ c.selected ? `#${c.rank}` : '·' }} {{ c.service_id }}
              </strong>
              <span class="mono" style="font-size: 10px; color: var(--ink-muted);">w={{ c.risk_weight }} · c={{ c.cost }}</span>
            </div>
            <div class="mono" style="font-size: 10px; color: var(--ink-muted); margin-top: 2px;">
              {{ c.role.replace('_client', '').replace('authorized_', '') }} · {{ c.ingress === 'direct_ip' ? 'direct' : 'proxy' }} · {{ c.ip_family }}
            </div>
          </div>
        </div>
      </div>
      <div v-else style="color: var(--ink-muted); font-size: 12px; padding: 8px 0;">正在加载选测数据...</div>
    </div>

    <section class="panel" data-testid="paired-followup-panel">
      <div class="panel-head">
        <div>
          <h3 class="panel-title">双栈认证配对（E12）与观测缺失下的自适应补测</h3>
          <div style="font-size: 12px; color: var(--ink-muted); margin-top: 2px;" v-if="pfAudit || pfBench">
            {{ pfSum.bench_executed_date || '归档' }} 离线回放（{{ positiveCount(pfTrials) ? `${pfTrials.toLocaleString()} 遮蔽组合` : '未完成复算' }}
            <template v-if="positiveCount(pfSplit?.repeats)"> ＋ {{ pfSplit.repeats.toLocaleString() }} 次分层重排</template>）
            <template v-if="pfBench?.completed_runs">与五节点 {{ pfSum.bench_scenario_count || '—' }} 场景（{{ pfBench.completed_runs }} 次）独立验证</template>
          </div>
        </div>
        <span
          v-if="pfPlanSum"
          class="pill"
          :class="pairedAllMatch ? 'st-ok' : 'st-leak'"
          data-testid="paired-plan-badge"
        >
          {{ pfPlanSum.paired_minimum }} 项最小配对 · {{ pfPlanSum.paired_exact_18_count }} / {{ pfPlanSum.distinct_paired_solutions }} {{ pairedAllMatch ? '全匹配' : '匹配' }}
        </span>
        <span v-else class="pill st-unk">未完成复算</span>
      </div>

      <div v-if="pfErr" style="color: var(--leak); font-size: 12px; padding: 8px 0;">{{ pfErr }}</div>
      <div v-else-if="!pfAudit?.combined_masking && !pfPlanSum && !maskingCards.some(card => card.data)" style="color: var(--ink-muted); font-size: 12px; padding: 8px 0;">
        尚未载入完整离线复算审计产物（运行 experiments/eval_paired_replay.py --write-audit 生成后刷新）。
      </div>

      <div v-else class="ribbon" style="margin-bottom: 12px;">
        <div class="stat-tile" v-if="pfPlanSum">
          <div class="stat-label">E12 双栈配对恢复</div>
          <div class="stat-val" :style="{ color: pairedAllMatch ? 'var(--ok)' : 'var(--leak)' }">
            {{ pfPlanSum.paired_exact_18_count }} / {{ pfPlanSum.distinct_paired_solutions }}
          </div>
          <div class="stat-sub">
            {{ pfPlanSum.augmented_plan_size }} 项 {{ pfPlanSum.augmented_exact_18_count }}/{{ pfPlanSum.original_solutions }} →
            {{ pfPlanSum.paired_minimum }} 项 {{ pfPlanSum.paired_restore_pct }}%（任意+1 仅 {{ pfPlanSum.single_addition_restore_pct }}%）
          </div>
        </div>

        <div v-for="{ id, label, data } in maskingCards" :key="id"
             class="stat-tile" :data-testid="`masking-${id}-tile`">
          <div class="stat-label">{{ label }}<template v-if="data"> ({{ data.trials.toLocaleString() }} 组)</template></div>
          <template v-if="data">
            <div class="stat-val" :style="{ color: data.hasIssue ? 'var(--leak)' : 'var(--teal-dark)' }">
              {{ -data.reduction }}%
            </div>
            <div class="stat-sub">
              {{ data.exact }}/{{ data.trials }} · 集合差异 {{ data.sets }} ·
              首选差异 {{ data.order }}（命中差异 {{ data.hits }}）
            </div>
          </template>
          <template v-else>
            <span class="pill st-unk">暂无数据</span>
            <div class="stat-sub">复算字段不完整或样本量无效</div>
          </template>
        </div>

        <div class="stat-tile" v-if="positiveCount(pfSplit?.repeats) && Number.isSafeInteger(pfSplit?.delta_weighted?.win)">
          <div class="stat-label">{{ pfSplit.repeats.toLocaleString() }} 次重排 RiskFill 胜率</div>
          <div class="stat-val" style="color: var(--indigo);">
            {{ pfSplit.delta_weighted.win }} / {{ pfSplit.repeats }}
          </div>
          <div class="stat-sub">
            均值 {{ fmtPct(pfSplit.mean_risk_weighted, 2) }} vs {{ fmtPct(pfSplit.mean_wg_weighted, 2) }}
          </div>
        </div>
      </div>

      <div v-if="pfBench?.by_strategy" style="margin-top: 10px;">
        <h4 style="margin: 0 0 6px; font-size: 13px; color: var(--teal-dark);">
          五节点独立验证（{{ pfSum.bench_scenario_range || '独立场景' }} × {{ pfSum.bench_strategy_count || '—' }} 策略 × {{ pfBench.rounds ?? '—' }} 轮 = {{ pfBench.completed_runs }} 次实测）
        </h4>
        <div style="overflow-x: auto;">
          <table class="order-table">
            <thead>
              <tr>
                <th>策略</th>
                <th>故障完全匹配</th>
                <th>对照误报</th>
                <th>均值总请求（初/补/串）</th>
                <th>主动验证耗时 / s</th>
                <th>端到端耗时 / s</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="(st, key) in pfBench.by_strategy"
                :key="key"
                :class="{ fast: key === 'adaptive_followup' }"
              >
                <td class="mono">{{ key }}</td>
                <td class="mono">{{ st.fault_exact_matches }} / {{ st.fault_runs }} ({{ fmtPct(st.fault_exact_rate, 1) }})</td>
                <td class="mono">{{ st.control_false_positives }} / {{ st.control_runs }}</td>
                <td class="mono">{{ st.mean_total_probes }} ({{ st.mean_primary_probes }}/{{ st.mean_followup_probes }}/{{ st.mean_serial_probes }})</td>
                <td class="mono">{{ fmtNum(st.mean_active_verify_sec, 3) }}</td>
                <td class="mono">{{ fmtNum(st.mean_end_to_end_sec, 3) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div v-if="pfPeak?.continuous_docker_stats?.combined_6containers" style="margin-top: 10px; font-size: 12px; color: var(--ink-muted);">
        {{ pfSum.order_peak_date || '归档' }} 连续容器监测峰值（{{ pfPeak.continuous_docker_stats.complete_6container_snapshots }} 组快照，跨度 {{ pfPeak.continuous_docker_stats.observed_elapsed_sec }} s，平均采样间隔 {{ fmtNum(pfPeak.continuous_docker_stats.observed_mean_gap_sec, 2) }} s）：
        总内存中位数 {{ pfPeak.continuous_docker_stats.combined_6containers.mem_mib?.median ?? '—' }} MiB、峰值 {{ pfPeak.continuous_docker_stats.combined_6containers.mem_mib?.max ?? '—' }} MiB；总 CPU 峰值 {{ pfPeak.continuous_docker_stats.combined_6containers.cpu_pct?.max ?? '—' }}%。
        <template v-if="pfAbba?.comparison">
          ABBA 监控开关对照（{{ (pfAbba.sequence || []).join(' → ') }}）：开监控均值 {{ pfAbba.comparison.monitor_on_mean_elapsed_sec }} s vs 关监控 {{ pfAbba.comparison.monitor_off_mean_elapsed_sec }} s（轮询开销 +{{ pfAbba.comparison.elapsed_overhead_sec }} s，探测 +{{ pfAbba.comparison.probe_wall_overhead_sec }} s）。
        </template>
      </div>
    </section>

    <section class="panel" v-if="extData?.serial_adaptive?.count && extData?.order_ablation?.forward">
      <div class="panel-head">
        <h3 class="panel-title">五节点复测 · 簇代表串行定位</h3>
        <span class="pill">{{ extPlanSum.serial_date || extData.serial_adaptive.run || '归档' }} · 同一批并行观测</span>
      </div>
      <div class="serial-grid">
        <div v-for="(title,key) in {exhaustive:'逐项串行', adaptive:'簇代表自适应'}" :key="key">
          <strong>{{ title }}</strong>
          <b>{{ extData.serial_adaptive[key].probes }} 次 · 场景均值 {{ fmtNum(extData.serial_adaptive[key].avg_sec, 2) }} 秒</b>
          {{ extData.serial_adaptive[key].peak_id || '峰值场景' }} 用时 {{ fmtNum(extData.serial_adaptive[key].peak_sec ?? extData.serial_adaptive[key].e14_sec, 2) }} 秒<br>
          首选命中 {{ extData.serial_adaptive[key].top1 }} / {{ extData.serial_adaptive.count }}　
          完全匹配 {{ extData.serial_adaptive[key].exact }} / {{ extData.serial_adaptive.count }}
        </div>
      </div>
      <p>
        探测次数减少 {{ fmtNum(extData.serial_adaptive.reduction_pct?.probes, 2) }}%，串行耗时减少 {{ fmtNum(extData.serial_adaptive.reduction_pct?.seconds, 2) }}%。证据缺失或推断冲突时逐项补测，本轮共回退 {{ extData.serial_adaptive.adaptive.fallback_groups }} 簇。
      </p>
      <template v-if="extData.serial_adaptive.evidence_ablation?.matrix?.length">
        <h3 class="panel-title" style="margin-top: 12px;">双因素离线消融 · 认证负例对照 × 串行规则计数</h3>
        <div style="overflow-x:auto">
          <table class="order-table">
            <thead><tr><th>认证负例对照</th><th>串行规则计数</th><th>首选命中</th><th>完全匹配</th><th>未完整定位</th></tr></thead>
            <tbody>
              <tr v-for="(row, idx) in extData.serial_adaptive.evidence_ablation.matrix" :key="idx" :class="{fast: row.auth_controls && row.serial_counters}">
                <td>{{ row.auth_controls ? `有（${extPlanSum.total_cases ?? '—'} 项）` : `无（原 ${extPlanSum.base_cases ?? '—'} 项）` }}</td>
                <td>{{ row.serial_counters ? '有' : '无' }}</td>
                <td>{{ row.top1 }} / {{ extData.serial_adaptive.count }}</td>
                <td>{{ row.exact }} / {{ extData.serial_adaptive.count }}</td>
                <td>{{ row.incomplete.join('、') || '无' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-if="extData.serial_adaptive.evidence_ablation.e06_single_counter_drop?.rule">
          逐项串行与簇代表采样给出相同的 {{ extData.serial_adaptive.evidence_ablation.matrix.length }} 组消融结果；在 E06 中单独移除 {{ extData.serial_adaptive.evidence_ablation.e06_single_counter_drop.rule }} 计数增量后，预测集合由 {{ extData.serial_adaptive.evidence_ablation.e06_single_counter_drop.with_counter.join(' + ') }} 退化为 {{ extData.serial_adaptive.evidence_ablation.e06_single_counter_drop.without_counter.join(' + ') }}。
        </p>
      </template>
      <h3 class="panel-title">并发分配与执行顺序 · 每种顺序各一轮（每轮 {{ retestSum?.configs_per_round ?? '—' }} 配置）</h3>
      <div style="overflow-x:auto">
        <table class="order-table">
          <thead><tr><th>顺序</th><th>方案</th><th>并发数</th><th>切换及健康检查 / 秒</th><th>并发探测 / 秒</th><th>其他 / 秒</th><th>总计 / 秒</th></tr></thead>
          <tbody v-for="(direction,field) in {forward:'正序',reverse:'逆序'}" :key="field">
            <tr v-for="key in extData.order_ablation[field].order" :key="key" :class="{fast:key==='balanced'}">
              <td>{{ direction }}</td>
              <td>{{ orderPlanLabel(key) }}</td>
              <td>{{ extData.order_ablation[field][key].workers.join('/') }}</td>
              <td v-for="metric in ['apply_And_health_sec','probe_wall_sec','other_sec','elapsed_sec']" :key="metric">{{ fmtNum(extData.order_ablation[field][key][metric], 2) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p>其他时间含采集和记录等开销。两种顺序下，按量方案的探测和总用时均最短。</p>
    </section>

    <div class="panel" v-if="extData?.extended?.scenarios?.length">
      <div class="panel-head">
        <h3 class="panel-title">五节点复测 · 双栈认证对照</h3>
        <span class="pill">{{ extData.extended.cases_per_scenario }} 项 / 场景</span>
      </div>
      <p>
        从同一批测量中提取原 {{ extPlanSum.base_cases ?? '—' }} 项，再加入 {{ extPlanSum.auth_control_cases ?? '—' }} 项认证对照。故障层完全匹配数从
        {{ extData.extended.scenarios.filter(s => s.base_exact_match).length }} / {{ extData.extended.scenarios.length }} 变为
        {{ extData.extended.scenarios.filter(s => s.exact_match).length }} / {{ extData.extended.scenarios.length }}。
      </p>
      <p v-if="extData.retest?.comparison?.balanced && retestSum">
        {{ retestSum.plans_count }} 组各测 {{ retestSum.rounds_per_plan }} 轮，每轮以相同顺序运行 {{ retestSum.configs_per_round ?? '—' }} 个配置，总并发上限均为 {{ retestSum.total_concurrency ?? '—' }}。
        {{ retestSum.main_cases }} 项全测用时 {{ fmtNum(extData.retest.comparison.main.elapsed_sec, 2) }} 秒；
        {{ retestSum.short_cases }} 项回归测试均分并发名额（{{ retestSum.short_workers.join('/') }}）时用时 {{ fmtNum(extData.retest.comparison.short.elapsed_sec, 2) }} 秒；
        按任务量分配（{{ retestSum.balanced_workers.join('/') }}）后用时 {{ fmtNum(extData.retest.comparison.balanced.elapsed_sec, 2) }} 秒，比全测减少 {{ extData.retest.comparison.vs_full_pct }}%。计时包含配置切换和健康检查。
      </p>
      <div style="overflow-x:auto">
        <table>
          <thead>
            <tr>
              <th>场景</th>
              <th>{{ extPlanSum.base_cases ?? '基础' }} 项定位</th>
              <th>{{ extPlanSum.total_cases ?? '扩展' }} 项定位</th>
              <th>{{ extPlanSum.total_cases ?? '扩展' }} 项完全匹配</th>
              <th>未知数</th>
              <th>串行复测次数</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in extData.extended.scenarios" :key="s.scenario_id">
              <td class="mono">{{ s.scenario_id }}</td>
              <td>{{ s.base_predicted_layers.join(' / ') || '未定位' }}</td>
              <td>{{ s.predicted_layers.join(' / ') || '未定位' }}</td>
              <td>{{ s.exact_match ? '是' : '否' }}</td>
              <td>{{ s.measurement.unknown_cases }}</td>
              <td>{{ s.serial_cases_probed }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p>源站健康检查失败时，访问策略判定保留未知。服务故障仍可通过健康检查定位。</p>
      <table v-if="extData.full_remediation?.length">
        <thead><tr><th>恢复试验</th><th>恢复前符合率</th><th>恢复后符合率</th><th>恢复后未知数</th></tr></thead>
        <tbody><tr v-for="r in extData.full_remediation" :key="r.scenario_id">
          <td>{{ r.scenario_id }}</td><td>{{ fmtPct(r.before?.compliance_rate, 1) }}</td>
          <td>{{ fmtPct(r.after?.compliance_rate, 1) }}</td><td>{{ r.after?.unknown_cases ?? '—' }}</td>
        </tr></tbody>
      </table>
    </div>

    <div class="panel" v-if="extData?.auth?.stages?.length">
      <h3 class="panel-title">管理代理双栈回环对照</h3>
      <p>本机 Nginx 回环实测，每个阶段分别检查 IPv4 与 IPv6 的有效、缺失和无效令牌。</p>
      <table style="width:100%;text-align:center">
        <thead><tr><th>配置</th><th>HTTP 200</th><th>HTTP 403</th><th>源站命中</th><th>策略偏差</th><th>定位</th></tr></thead>
        <tbody><tr v-for="stage in extData.auth.stages" :key="stage.stage">
          <td>{{ ({reference:'参考策略', policy_change:'移除校验', restored:'恢复校验'})[stage.stage] || stage.stage }}</td>
          <td>{{ stage.records.filter(r => r.http_status === 200).length }}</td>
          <td>{{ stage.records.filter(r => r.http_status === 403).length }}</td>
          <td>{{ stage.records.filter(r => r.server_log_hit).length }}</td>
          <td>{{ stage.violations }}</td><td>{{ stage.diagnosis || '无异常' }}</td>
        </tr></tbody>
      </table>
    </div>

    <div class="panel" v-if="extData?.ext?.summary">
      <div class="panel-head">
        <div>
          <h3 class="panel-title">
            原 {{ extPlanSum.base_cases ?? '—' }} 项计划的扩展实验（共 {{ extData.ext.summary.total_scenarios }} 场景：初始 {{ extPlanSum.e01_e14_count ?? '—' }} 例 + 独立留出 {{ extPlanSum.holdout_count ?? '—' }} 例）
          </h3>
          <div class="mono" style="font-size: 11px; color: var(--ink-muted); margin-top: 3px;" v-if="extData.ext.summary_e01_e14 && extData.ext.summary_e15_e18_holdout">
            E01–E14 升级后：Top-1={{ fmtPct(extData.ext.summary_e01_e14.top1_accuracy, 1) }} · Exact={{ fmtPct(extData.ext.summary_e01_e14.exact_match_accuracy, 1) }} · F1={{ fmtPct(extData.ext.summary_e01_e14.macro_f1, 1) }}
            （旧阈值 F1={{ fmtPct(extData.ext.summary_e01_e14_orig_threshold?.macro_f1, 1) }}） |
            E15–E18 新留出：Top-1={{ fmtPct(extData.ext.summary_e15_e18_holdout.top1_accuracy, 1) }} · Exact={{ fmtPct(extData.ext.summary_e15_e18_holdout.exact_match_accuracy, 1) }} · F1={{ fmtPct(extData.ext.summary_e15_e18_holdout.macro_f1, 1) }}
          </div>
        </div>
        <div class="mono" style="font-size: 12px; color: var(--teal-dark);">
          全部 Top-1={{ fmtPct(extData.ext.summary.top1_accuracy, 1) }} ·
          Exact={{ fmtPct(extData.ext.summary.exact_match_accuracy, 1) }} ·
          Macro-F1={{ fmtPct(extData.ext.summary.macro_f1, 1) }}
        </div>
      </div>
      <div style="overflow-x: auto;">
        <table>
          <thead>
            <tr>
              <th>实例</th>
              <th>类别</th>
              <th>真实故障层</th>
              <th>预测故障层</th>
              <th>Top-1</th>
              <th>F1</th>
              <th>并行检测 (ms)</th>
              <th>串行诊断 (ms)</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in extData.ext.scenarios" :key="s.scenario_id">
              <td class="mono" style="font-weight: 700;">{{ s.scenario_id }}</td>
              <td class="mono">{{ s.category }}</td>
              <td class="mono">{{ s.true_layers.join(', ') }}</td>
              <td class="mono">{{ s.predicted_layers.join(', ') || '-' }}</td>
              <td><span class="pill" :class="s.top1_hit ? 'st-ok' : 'st-leak'">{{ s.top1_hit ? '✓' : '✕' }}</span></td>
              <td class="mono">{{ fmtNum(s.f1, 3) }}</td>
              <td class="mono">{{ s.parallel_detect_ms }}</td>
              <td class="mono">{{ s.serial_probe_ms }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <div class="split-even" v-if="extData?.remediation?.length || perfContainers.length">
      <div class="panel" v-if="extData?.remediation?.length">
        <div class="panel-head">
          <h3 class="panel-title">原 {{ extPlanSum.base_cases ?? '—' }} 项计划的恢复对照</h3>
          <span class="pill">恢复 {{ extData.remediation.filter(r => r.after.compliance_rate === 1 && !r.after.unknown_cases).length }} / {{ extData.remediation.length }}</span>
        </div>
        <div style="overflow-x: auto;">
          <table>
            <thead>
              <tr>
                <th>场景</th>
                <th>修复前符合率 / 越权</th>
                <th>修复后符合率 / 越权</th>
                <th>规则命中</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="r in extData.remediation" :key="r.scenario_id">
                <td>
                  <div class="mono" style="font-weight: 700;">{{ r.scenario_id }}</div>
                  <div style="font-size: 11px; color: var(--ink-muted);">{{ r.description }}</div>
                </td>
                <td class="mono">
                  <span class="pill st-leak">{{ fmtPct(r.before?.compliance_rate, 1) }} · 越权 {{ r.before?.leak_count ?? '—' }}</span>
                </td>
                <td class="mono">
                  <span class="pill st-ok">{{ fmtPct(r.after?.compliance_rate, 1) }} · 越权 {{ r.after?.leak_count ?? '—' }}</span>
                </td>
                <td class="mono">{{ r.before_counter_hits }} → {{ r.after_counter_hits }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="panel" v-if="perfContainers.length && perfSum">
        <div class="panel-head">
          <h3 class="panel-title">工程资源开销与独立复现一致性验证</h3>
          <span class="pill" :class="extData.perf.all_repro_consistent ? 'st-ok' : 'st-leak'">
            {{ extData.perf.all_repro_consistent ? `✓ ${perfSum.repro_passed}/${perfSum.repro_total} 实例复现一致` : `复现存在差异 (${perfSum.repro_passed}/${perfSum.repro_total})` }}
          </span>
        </div>
        <div class="ribbon" style="margin-bottom: 10px;">
          <div class="stat-tile">
            <div class="stat-label">{{ perfSum.container_count }} 容器单次活跃快照内存</div>
            <div class="stat-val" style="color: var(--teal-dark); font-size: 20px;">
              {{ fmtNum(perfSum.active_mem_mib, 1) }} MiB
            </div>
            <div class="stat-sub">
              空闲快照 {{ fmtNum(perfSum.idle_mem_mib, 1) }} MiB · 总限额 {{ perfSum.total_mem_limit_mib }} MiB
            </div>
          </div>
          <div class="stat-tile" v-if="extData.order_peak_20261225?.continuous_docker_stats?.combined_6containers">
            <div class="stat-label">连续运行监控内存峰值</div>
            <div class="stat-val" style="color: var(--indigo); font-size: 20px;">
              {{ extData.order_peak_20261225.continuous_docker_stats.combined_6containers.mem_mib?.max ?? '—' }} MiB
            </div>
            <div class="stat-sub">
              {{ extData.order_peak_20261225.continuous_docker_stats.complete_6container_snapshots }} 组快照 · 均间隔 {{ fmtNum(extData.order_peak_20261225.continuous_docker_stats.observed_mean_gap_sec, 2) }} s
            </div>
          </div>
          <div class="stat-tile">
            <div class="stat-label">隔离环境冷启动</div>
            <div class="stat-val" style="font-size: 20px;">{{ extData.perf.lab_up_sec }} s</div>
            <div class="stat-sub">{{ perfSum.repro_total }} 实例复现耗时 {{ extData.perf.repro_3_scenarios_sec }} s</div>
          </div>
        </div>
        <table>
          <thead>
            <tr>
              <th>隔离容器</th>
              <th>CPU 占用</th>
              <th>活跃内存 / 上限</th>
              <th>PIDs</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="ctr in perfContainers" :key="ctr.container">
              <td class="mono" style="font-weight: 700;">{{ ctr.container }}</td>
              <td class="mono">{{ ctr.cpu_perc }}</td>
              <td class="mono">{{ ctr.mem_usage }}</td>
              <td class="mono">{{ ctr.pids }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>

<style scoped>
.serial-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,260px),1fr));gap:12px}
.serial-grid div{background:#f7efe4;padding:16px;border-radius:10px;line-height:1.8;color:#3b2820}
.serial-grid b{display:block;font-size:18px;color:#7c320a}
.order-table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}
.order-table :is(td,th){text-align:right;padding:10px;white-space:nowrap;border-bottom:1px solid #e4d9cc}
.order-table .fast{background:#fbefe0;color:#7c320a;font-weight:600}
</style>

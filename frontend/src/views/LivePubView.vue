<script setup>
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { apiGet, diffBadge, layerLabel } from '../api'

const props = defineProps({
  scenarios: { type: Array, default: () => [] },
  workMode: { type: String, default: 'isolated' },
  liveLabEnabled: { type: Boolean, default: false },
  redact: { type: Boolean, default: true }
})

const SHOWCASE_ORDER = ['M37', 'M39', 'M01', 'M17', 'M25', 'M29', 'C01']

const targetScenario = ref('M37')
const streaming = ref(false)
const streamRecords = ref([])
const streamSummary = ref(null)
const streamCounters = ref([])
const streamDiagnosis = ref(null)
const streamStatus = ref('待命：选择白名单隔离变异或点击一键修复复验')
const pubData = ref(null)
const pubErr = ref('')

let es = null

const effectiveMode = computed(() => {
  if (!props.liveLabEnabled || props.workMode === 'replay') return 'replay'
  return 'live'
})

const scenarioOptions = computed(() => {
  const list = props.scenarios || []
  if (!list.length) {
    return [{ scenario_id: targetScenario.value, label: `${targetScenario.value} · 等待加载场景元数据` }]
  }
  const byId = new Map(list.map(s => [s.scenario_id, s]))
  const ordered = []
  for (const sid of SHOWCASE_ORDER) {
    if (byId.has(sid)) ordered.push(byId.get(sid))
  }
  for (const s of list) {
    if (!SHOWCASE_ORDER.includes(s.scenario_id)) ordered.push(s)
  }
  return ordered.map(s => {
    const tag = s.is_control ? '对照' : `w=${s.weight}`
    return {
      scenario_id: s.scenario_id,
      label: `${s.scenario_id} · ${s.description || s.fault_class} (${tag})`
    }
  })
})

const pubCombined = computed(() => pubData.value?.combined_regular_summary || null)

function originLogCell(exp) {
  if (exp.exp_id === 'P1a' || exp.exp_id === 'P2a') return '— (既有站点只读)'
  if (exp.exp_id === 'P4-ECS-v6') return '—'
  if (exp.exp_id === 'P1b' || exp.exp_id === 'P2b' || exp.exp_id === 'P4-Alt') return '— (未达源站)'
  return `${exp.origin_verified_hits}/${exp.samples}`
}

function verdictPillClass(conformant) {
  if (conformant === true) return 'st-ok'
  if (conformant === false) return 'st-leak'
  return 'st-unk'
}

function verdictSymbol(conformant) {
  if (conformant === true) return '✓'
  if (conformant === false) return '✕'
  return '?'
}

function closeStream() {
  if (es) {
    es.close()
    es = null
  }
  streaming.value = false
}

function startStream(sid) {
  closeStream()
  streamRecords.value = []
  streamSummary.value = null
  streamCounters.value = []
  streamDiagnosis.value = null
  streaming.value = true
  const modeParam = effectiveMode.value
  const modeText = modeParam === 'live' ? 'SSE 实时注入' : '受控冻结回放'
  streamStatus.value = `正在通过 ${modeText} 执行场景 ${sid} 双栈探测...`

  const url = `/api/live/stream?scenario_id=${encodeURIComponent(sid)}&mode=${modeParam}&redact=${props.redact}`
  es = new EventSource(url)
  es.addEventListener('start', ev => {
    const msg = JSON.parse(ev.data)
    streamStatus.value = `正在通过 ${modeText} 执行场景 ${msg.scenario_id}（共 ${msg.total ?? '—'} 项双栈探测）...`
  })
  es.addEventListener('probe', ev => {
    const msg = JSON.parse(ev.data)
    streamRecords.value.push(msg.record)
    streamStatus.value = `进度 ${msg.index}/${msg.total} · 最新 ${msg.record.case_id} → ${msg.record.diff_status}`
  })
  es.addEventListener('complete', ev => {
    const msg = JSON.parse(ev.data)
    streamSummary.value = msg.summary
    streamCounters.value = msg.counter_hits || []
    streamDiagnosis.value = msg.diagnosis || null
    const doneLabel = msg.mode === 'live' ? '实时隔离执行' : '受控冻结回放'
    streamStatus.value = `场景 ${msg.scenario_id} 验证完成（${doneLabel}）· 漏放 ${msg.summary?.leak_count ?? 0} · 误拒 ${msg.summary?.false_deny_count ?? 0}`
    closeStream()
  })
  es.addEventListener('error', () => {
    if (streaming.value) {
      streamStatus.value = 'SSE 连接中断，可切换至“离线回放”模式无依赖重播冻结实测。'
      closeStream()
    }
  })
}

async function loadPublic() {
  pubErr.value = ''
  try {
    pubData.value = await apiGet(`/api/public?redact=${props.redact}`)
  } catch (e) {
    pubData.value = null
    pubErr.value = e?.message || '公网实测接口加载失败'
  }
}

watch(() => props.redact, loadPublic)
onMounted(loadPublic)
onUnmounted(closeStream)
</script>

<template>
  <div style="display: flex; flex-direction: column; gap: 16px;">
    <div class="panel">
      <div class="panel-head">
        <div>
          <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap;">
            <h2 class="panel-title">隔离域 SSE 变异验证与一键修复复验</h2>
            <span class="pill" :class="liveLabEnabled ? 'st-ok' : 'st-unk'">
              {{ liveLabEnabled ? '实时隔离容器模式已启用' : '只读容器模式 · 受控冻结回放' }}
            </span>
          </div>
          <div class="mono" style="font-size: 12px; color: var(--teal-dark); margin-top: 4px;">{{ streamStatus }}</div>
        </div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center;">
          <select class="select mono" v-model="targetScenario" :disabled="streaming">
            <option v-for="opt in scenarioOptions" :key="opt.scenario_id" :value="opt.scenario_id">
              {{ opt.label }}
            </option>
          </select>
          <button class="btn btn-teal" :disabled="streaming" @click="startStream(targetScenario)">
            ▶ {{ effectiveMode === 'live' ? '注入并流式探测' : '流式回放验证' }}
          </button>
          <button class="btn" :disabled="streaming" @click="startStream('C01')">
            ✓ 一键隔离修复复验 (C01)
          </button>
        </div>
      </div>

      <div class="ribbon" v-if="streamSummary" style="margin-bottom: 12px;">
        <div class="stat-tile">
          <div class="stat-label">策略符合率</div>
          <div class="stat-val" :style="{ color: streamSummary.compliance_rate === 1 ? 'var(--ok)' : 'var(--leak)' }">
            {{ (streamSummary.compliance_rate * 100).toFixed(1) }}%
          </div>
        </div>
        <div class="stat-tile">
          <div class="stat-label">越权放行 (LEAK)</div>
          <div class="stat-val" :style="{ color: streamSummary.leak_count ? 'var(--leak)' : 'var(--ok)' }">
            {{ streamSummary.leak_count }}
          </div>
        </div>
        <div class="stat-tile">
          <div class="stat-label">运行态绕过 (P≠O)</div>
          <div class="stat-val" :style="{ color: streamSummary.runtime_bypass_count ? 'var(--bypass)' : 'var(--ok)' }">
            {{ streamSummary.runtime_bypass_count }}
          </div>
        </div>
        <div class="stat-tile">
          <div class="stat-label">合法访问误拒</div>
          <div class="stat-val" :style="{ color: streamSummary.false_deny_count ? 'var(--fdeny)' : 'var(--ok)' }">
            {{ streamSummary.false_deny_count }}
          </div>
        </div>
        <div class="stat-tile" v-if="streamDiagnosis">
          <div class="stat-label">跨层诊断 Top-1</div>
          <div class="stat-val" style="font-size: 14px; margin-top: 8px; color: var(--teal-dark);">
            {{ streamDiagnosis.abstained ? '无异常 / 弃权' : layerLabel(streamDiagnosis.candidates?.[0]?.layer) }}
          </div>
        </div>
      </div>

      <div
        v-if="streamDiagnosis && !streamDiagnosis.abstained"
        style="margin-bottom: 12px; padding: 12px 14px; border-radius: 8px; border: 1px solid var(--line); background: var(--paper-soft);"
      >
        <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px;">
          <div style="font-size: 13px; font-weight: 700; color: var(--teal-dark);">
            根因定位：{{ layerLabel(streamDiagnosis.candidates?.[0]?.layer) }}
            <span class="mono" style="font-weight: 400; color: var(--ink-muted); margin-left: 8px;">
              score={{ streamDiagnosis.candidates?.[0]?.score?.toFixed(1) }} · {{ (streamDiagnosis.candidates?.[0]?.reasons || []).join(' · ') }}
            </span>
          </div>
          <div v-if="streamDiagnosis.predicted_layers?.length" style="display: flex; gap: 6px; flex-wrap: wrap;">
            <span v-for="ly in streamDiagnosis.predicted_layers" :key="ly" class="pill st-bypass">{{ layerLabel(ly) }}</span>
          </div>
        </div>
        <div style="font-size: 12px; margin-top: 6px; color: var(--ink);">{{ streamDiagnosis.fix_suggestion }}</div>
        <pre v-if="streamDiagnosis.fix_diff" class="code-box" style="margin-top: 8px;">{{ streamDiagnosis.fix_diff }}</pre>
      </div>

      <div v-if="streamRecords.length" style="max-height: 290px; overflow-y: auto; border: 1px solid var(--line); border-radius: 8px;">
        <table>
          <thead>
            <tr>
              <th>case_id</th>
              <th>E / P / O</th>
              <th>判定</th>
              <th>TCP / HTTP</th>
              <th>源站日志</th>
              <th>耗时 (ms)</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in streamRecords" :key="r.case_id">
              <td class="mono">{{ r.case_id }}</td>
              <td class="mono">{{ r.expected }} / {{ r.predicted }} / {{ r.observed === 'DENY_EVIDENCED' ? 'DENY' : r.observed }}</td>
              <td>
                <span class="pill" :class="diffBadge(r.diff_status).cls">
                  {{ diffBadge(r.diff_status).sym }} {{ diffBadge(r.diff_status).label }}
                </span>
              </td>
              <td class="mono">{{ r.tcp_status }} / {{ r.http_status ?? '-' }}</td>
              <td class="mono">{{ r.server_log_hit ? 'HIT' : '-' }}</td>
              <td class="mono">{{ r.duration_ms }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2 class="panel-title">RQ4：真实公网与私有组网多入口实测档案（P1–P6）</h2>
          <div style="font-size: 12px; color: var(--ink-muted);">
            符合率只统计可判定请求，超时记为未知，耗时统计包含等待超时。
          </div>
        </div>
        <span class="pill st-ok" v-if="pubData?.ready" data-testid="public-summary-badge">
          常规 {{ pubCombined?.total_probes ?? pubData.total_probes }} 次（主 {{ pubCombined?.main_regular_probes ?? pubData.total_probes }} + 补 {{ pubCombined?.ipv6_neg_probes ?? 0 }}）·
          P6 对照 {{ pubCombined?.p6_ab_probes ?? (pubData.p6_config_ab?.length || 0) }} 次
        </span>
      </div>

      <div v-if="pubErr" style="padding: 16px; color: var(--leak);">{{ pubErr }}</div>
      <div v-else-if="!pubData?.ready" style="padding: 20px; text-align: center; color: var(--ink-muted);">
        尚未载入真实公网实测数据（执行 experiments/run_pub.py 后自动展示）。
      </div>

      <div v-else style="display: flex; flex-direction: column; gap: 14px;">
        <div v-if="pubData.vantage_nodes?.length" style="display: flex; gap: 8px; flex-wrap: wrap;">
          <span v-for="vn in pubData.vantage_nodes" :key="vn.node_id" class="pill st-unk">
            {{ vn.role }}
          </span>
        </div>

        <div style="overflow-x: auto;">
          <table>
            <thead>
              <tr>
                <th>实验编号</th>
                <th>测量位置与目标入口</th>
                <th>协议族</th>
                <th>预期意图</th>
                <th>实测结果</th>
                <th>可判定数 / 总数 · 符合率</th>
                <th>中位时延 (IQR)</th>
                <th>源站日志核验</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="exp in pubData.experiments" :key="exp.exp_id">
                <td class="mono" style="font-weight: 700;">{{ exp.exp_id }}</td>
                <td>
                  <div>{{ exp.label }}</div>
                  <div class="mono" style="font-size: 11px; color: var(--ink-muted);">{{ exp.target_desc }}</div>
                </td>
                <td class="mono">{{ exp.ip_family.toUpperCase() }}</td>
                <td class="mono">{{ exp.expected }}</td>
                <td>
                  <span class="pill" :class="verdictPillClass(exp.conformant)">
                    {{ verdictSymbol(exp.conformant) }} {{ exp.observed_summary }}
                  </span>
                </td>
                <td class="mono">{{ exp.known_samples ?? exp.samples }} / {{ exp.samples }} · {{ exp.match_rate == null ? '—' : (exp.match_rate * 100).toFixed(1) + '%' }}</td>
                <td class="mono">{{ exp.median_ms != null ? `${exp.median_ms}ms (IQR ${exp.iqr_ms}ms)` : 'N/A' }}</td>
                <td class="mono">{{ originLogCell(exp) }}</td>
              </tr>
            </tbody>
          </table>
        </div>

        <div v-if="pubData.ipv6_neg_20261225?.experiments?.length">
          <div style="font-size: 13px; font-weight: 700; margin-bottom: 6px;" data-testid="public-ipv6-neg-heading">
            {{ pubData.ipv6_neg_20261225.executed_date || pubCombined?.ipv6_neg_date || '补充批次' }} 独立补充：IPv6 负例对照（{{ pubData.ipv6_neg_20261225.experiments.map(e => e.exp_id).join(' / ') }}，本批 {{ pubData.ipv6_neg_20261225.total_probes }} 次；
            <template v-if="pubCombined">
              合并常规 {{ pubCombined.total_probes }} 次：可判定 {{ pubCombined.known_samples }} 次、明确符合 {{ pubCombined.conformant_samples }}/{{ pubCombined.known_samples }}、不符合 {{ pubCombined.non_conformant_samples }} 次、未知 {{ pubCombined.unknown_samples }} 次；P6 对照另计 {{ pubCombined.p6_ab_probes }} 次
            </template>）
          </div>
          <table>
            <thead>
              <tr>
                <th>实验编号</th>
                <th>测量位置与目标入口</th>
                <th>协议族</th>
                <th>预期意图</th>
                <th>实测结果</th>
                <th>可判定 / 总数 · 符合率</th>
                <th>中位时延 (IQR)</th>
                <th>源站日志核验</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="exp in pubData.ipv6_neg_20261225.experiments" :key="exp.exp_id">
                <td class="mono" style="font-weight: 700;">{{ exp.exp_id }}</td>
                <td>
                  <div>{{ exp.label }}</div>
                  <div class="mono" style="font-size: 11px; color: var(--ink-muted);">{{ exp.target_desc }}</div>
                </td>
                <td class="mono">{{ exp.ip_family.toUpperCase() }}</td>
                <td class="mono">{{ exp.expected }}</td>
                <td>
                  <span class="pill" :class="verdictPillClass(exp.conformant)">
                    {{ verdictSymbol(exp.conformant) }} {{ exp.observed_summary }}
                  </span>
                </td>
                <td class="mono">{{ exp.known_samples }} / {{ exp.samples }} · {{ exp.match_rate == null ? '—' : (exp.match_rate * 100).toFixed(1) + '%' }}</td>
                <td class="mono">{{ exp.median_ms != null ? `${exp.median_ms}ms (IQR ${exp.iqr_ms}ms)` : 'N/A' }}</td>
                <td class="mono">{{ exp.origin_verified_hits }}/{{ exp.samples }}</td>
              </tr>
            </tbody>
          </table>
        </div>

        <div v-if="pubData.p6_config_ab?.length">
          <div style="font-size: 13px; font-weight: 700; margin-bottom: 6px;">
            P6：Cloudflare 域名入口安全配置调整前后对照验证（共 {{ pubData.p6_config_ab.length }} 次）
          </div>
          <table>
            <thead>
              <tr>
                <th>阶段</th>
                <th>目标服务</th>
                <th>预期</th>
                <th>实测状态</th>
                <th>HTTP</th>
                <th>源站日志</th>
                <th>耗时 (ms)</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(p, idx) in pubData.p6_config_ab" :key="idx">
                <td class="mono">{{ p.phase === 'before_misconfigured' ? '调整前 (误放通 /admin)' : '调整后 (最小权限)' }}</td>
                <td class="mono">{{ p.service }}</td>
                <td class="mono">{{ p.expected }}</td>
                <td>
                  <span class="pill" :class="verdictPillClass(p.conformant)">
                    {{ verdictSymbol(p.conformant) }} {{ p.observed }}
                  </span>
                </td>
                <td class="mono">{{ p.http_status }}</td>
                <td class="mono">{{ p.origin_log_hit ? 'HIT' : '-' }}</td>
                <td class="mono">{{ p.duration_ms }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  </div>
</template>

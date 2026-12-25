<script setup>
import { computed, ref, watch } from 'vue'
import { apiGet, diffBadge, layerLabel } from '../api'

const props = defineProps({
  scenarios: { type: Array, default: () => [] },
  scenarioId: { type: String, default: 'M37' },
  intentMeta: { type: Object, default: null },
  redact: { type: Boolean, default: true }
})
const emit = defineEmits(['update:scenarioId', 'open-matrix', 'inspect-case'])

const detail = ref(null)
const loading = ref(false)

async function load() {
  if (!props.scenarioId) return
  loading.value = true
  try {
    detail.value = await apiGet(`/api/scenario/${props.scenarioId}?redact=${props.redact}`)
  } finally {
    loading.value = false
  }
}

watch(() => [props.scenarioId, props.redact], load, { immediate: true })

const deviations = computed(() =>
  (detail.value?.records || []).filter(r =>
    ['INTENT_LEAK', 'RUNTIME_BYPASS', 'INTENT_FALSE_DENY', 'WRONG_SERVICE'].includes(r.diff_status)
  )
)

function firstPathFault(role, ingress, fam) {
  return deviations.value.find(r => r.source_id === role && r.ingress === ingress && r.ip_family === fam) || null
}

function hasPathFault(role, ingress, fam) {
  return Boolean(firstPathFault(role, ingress, fam))
}

function firstSvcFault(ingress, svc) {
  return deviations.value.find(r => r.ingress === ingress && r.service_id === svc) || null
}

function hasSvcFault(ingress, svc) {
  return Boolean(firstSvcFault(ingress, svc))
}

function firstServiceNodeFault(svc) {
  return deviations.value.find(d => d.service_id === svc) || null
}

function jumpToFault(rec) {
  if (!rec) return
  emit('inspect-case', { scenarioId: props.scenarioId, caseId: rec.case_id })
}

const roles = [
  { id: 'public_client', label: 'public_client', sub: '10.240.10.10 / fd42::10', y: 72 },
  { id: 'internal_client', label: 'internal_client', sub: '10.240.30.10 / fd42::30', y: 192 },
  { id: 'authorized_admin', label: 'authorized_admin', sub: '10.240.40.10 / fd42::40', y: 312 }
]

const ingresses = [
  { id: 'direct_ip', label: 'Direct Origin IP', sub: 'nftables table inet + NAT', y: 120 },
  { id: 'proxy_overlay', label: 'Proxy / Overlay Edge', sub: 'Nginx 8091-8093 + ACL', y: 270 }
]

const services = computed(() => {
  const byId = new Map((props.intentMeta?.services || []).map(s => [s.id, s]))
  const rw = props.intentMeta?.risk_weights || {}
  return [
    { id: 'public', y: 72 },
    { id: 'backend', y: 192 },
    { id: 'admin', y: 312 }
  ].map(base => {
    const meta = byId.get(base.id)
    const port = meta?.port
    const w = meta?.risk ?? rw[base.id]
    return {
      ...base,
      label: port ? `${base.id} :${port}` : base.id,
      sub: w != null ? `风险权重 w=${w}` : '模拟服务'
    }
  })
})

const totalMatrixCells = computed(
  () => detail.value?.summary?.total_records ?? props.intentMeta?.candidate_case_count ?? '—'
)
</script>

<template>
  <div style="display: flex; flex-direction: column; gap: 16px;">
    <div class="panel">
      <div class="panel-head">
        <div>
          <h2 class="panel-title">隔离多入口场景选择与三方差分态势</h2>
          <div style="font-size: 12px; color: var(--ink-muted); margin-top: 2px;">
            {{ detail?.meta?.description || '加载场景快照...' }}
          </div>
        </div>
        <div style="display: flex; gap: 10px; align-items: center;">
          <select
            class="select mono"
            :value="scenarioId"
            @change="emit('update:scenarioId', $event.target.value)"
          >
            <option v-for="s in scenarios" :key="s.scenario_id" :value="s.scenario_id">
              {{ s.scenario_id }} [模板{{ s.template_id }}] · {{ s.fault_class }} (漏放:{{ s.leak_count }} 误拒:{{ s.false_deny_count }})
            </option>
          </select>
          <button class="btn btn-teal" @click="emit('open-matrix')">查看 {{ totalMatrixCells }} 格矩阵 →</button>
        </div>
      </div>

      <div class="ribbon" v-if="detail">
        <div class="stat-tile">
          <div class="stat-label">策略符合率</div>
          <div class="stat-val" :style="{ color: detail.summary.compliance_rate === 1 ? 'var(--ok)' : 'var(--leak)' }">
            {{ (detail.summary.compliance_rate * 100).toFixed(1) }}%
          </div>
          <div class="stat-sub">{{ detail.summary.known_cases }}/{{ detail.summary.valid_cases }} 明确观测</div>
        </div>
        <div class="stat-tile">
          <div class="stat-label">高危越权放行 (LEAK)</div>
          <div class="stat-val" :style="{ color: detail.summary.leak_count ? 'var(--leak)' : 'var(--ok)' }">
            {{ detail.summary.leak_count }}
          </div>
          <div class="stat-sub">含运行态绕过 {{ detail.summary.runtime_bypass_count }} 项</div>
        </div>
        <div class="stat-tile">
          <div class="stat-label">合法访问误拒</div>
          <div class="stat-val" :style="{ color: detail.summary.false_deny_count ? 'var(--fdeny)' : 'var(--ok)' }">
            {{ detail.summary.false_deny_count }}
          </div>
          <div class="stat-sub">错误服务路由 {{ detail.summary.wrong_service_count }} 项</div>
        </div>
        <div class="stat-tile">
          <div class="stat-label">IPv4/IPv6 双栈偏差对</div>
          <div class="stat-val" :style="{ color: detail.summary.dual_stack_divergent_pairs ? 'var(--indigo)' : 'var(--ok)' }">
            {{ detail.summary.dual_stack_divergent_pairs }} / {{ detail.summary.comparable_dual_stack_pairs }}
          </div>
          <div class="stat-sub">偏差率 {{ (detail.summary.dual_stack_divergence_rate * 100).toFixed(1) }}%</div>
        </div>
        <div class="stat-tile">
          <div class="stat-label">证据定位 Top-1 层级</div>
          <div class="stat-val" style="font-size: 15px; margin-top: 8px; color: var(--teal-dark);">
            {{ detail.diagnosis.abstained ? '无异常 / 弃权' : layerLabel(detail.diagnosis.candidates[0]?.layer) }}
          </div>
          <div class="stat-sub">nft 命中规则 {{ detail.counter_hits.length }} 条 · 日志 {{ detail.origin_log_count }} 条</div>
        </div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <h3 class="panel-title">三层多入口双栈访问流向图（实时渲染 E/P/O 异常路径）</h3>
        <div class="mono" style="display: flex; gap: 14px; font-size: 11px; color: var(--ink-muted);">
          <span><b style="color: #2e6b4e;">━━</b> IPv4 正常路径</span>
          <span><b style="color: #2d5986;">┄┄</b> IPv6 正常路径</span>
          <span><b style="color: #9e1f1f;">━━</b> E≠O / P≠O 异常路径</span>
        </div>
      </div>

      <svg viewBox="0 0 980 390" style="width: 100%; height: auto; display: block; background: #fcf9f4; border-radius: 10px; border: 1px solid var(--line);">
        <!-- Zone backdrops -->
        <rect x="18" y="16" width="235" height="358" rx="10" fill="#ffffff" stroke="#e4d9cc" />
        <text x="34" y="38" font-size="12" font-weight="700" fill="#63534b">来源角色层 ({{ roles.length }} Roles)</text>

        <rect x="355" y="16" width="270" height="358" rx="10" fill="#fbf3e8" stroke="#dfb695" stroke-dasharray="5 4" />
        <text x="371" y="38" font-size="12" font-weight="700" fill="#7c320a">多入口与策略过滤层 (pg-edge / nft)</text>

        <rect x="725" y="16" width="235" height="358" rx="10" fill="#ffffff" stroke="#e4d9cc" />
        <text x="741" y="38" font-size="12" font-weight="700" fill="#63534b">隔离模拟服务层 (pg-origin)</text>

        <!-- Role -> Ingress links (IPv4 solid, IPv6 dashed) -->
        <g v-for="r in roles" :key="r.id">
          <g v-for="ing in ingresses" :key="r.id + ing.id">
            <line
              :x1="238" :y1="r.y + 18" :x2="375" :y2="ing.y + 14"
              :stroke="hasPathFault(r.id, ing.id, 'ipv4') ? '#9e1f1f' : '#2e6b4e'"
              :stroke-width="hasPathFault(r.id, ing.id, 'ipv4') ? 3.5 : 1.4"
              :opacity="hasPathFault(r.id, ing.id, 'ipv4') ? 1 : 0.45"
              :style="{ cursor: hasPathFault(r.id, ing.id, 'ipv4') ? 'pointer' : 'default' }"
              @click="jumpToFault(firstPathFault(r.id, ing.id, 'ipv4'))"
            >
              <title v-if="hasPathFault(r.id, ing.id, 'ipv4')">点击跳转查看异常用例：{{ firstPathFault(r.id, ing.id, 'ipv4')?.case_id }}</title>
            </line>
            <line
              :x1="238" :y1="r.y + 32" :x2="375" :y2="ing.y + 32"
              :stroke="hasPathFault(r.id, ing.id, 'ipv6') ? '#9e1f1f' : '#2d5986'"
              :stroke-width="hasPathFault(r.id, ing.id, 'ipv6') ? 3.5 : 1.4"
              stroke-dasharray="6 4"
              :opacity="hasPathFault(r.id, ing.id, 'ipv6') ? 1 : 0.45"
              :style="{ cursor: hasPathFault(r.id, ing.id, 'ipv6') ? 'pointer' : 'default' }"
              @click="jumpToFault(firstPathFault(r.id, ing.id, 'ipv6'))"
            >
              <title v-if="hasPathFault(r.id, ing.id, 'ipv6')">点击跳转查看异常用例：{{ firstPathFault(r.id, ing.id, 'ipv6')?.case_id }}</title>
            </line>
          </g>
        </g>

        <!-- Ingress -> Service links -->
        <g v-for="ing in ingresses" :key="'o-' + ing.id">
          <g v-for="svc in services" :key="ing.id + svc.id">
            <line
              :x1="605" :y1="ing.y + 24" :x2="740" :y2="svc.y + 24"
              :stroke="hasSvcFault(ing.id, svc.id) ? '#9e1f1f' : '#78685f'"
              :stroke-width="hasSvcFault(ing.id, svc.id) ? 3.5 : 1.5"
              :opacity="hasSvcFault(ing.id, svc.id) ? 1 : 0.45"
              :style="{ cursor: hasSvcFault(ing.id, svc.id) ? 'pointer' : 'default' }"
              @click="jumpToFault(firstSvcFault(ing.id, svc.id))"
            >
              <title v-if="hasSvcFault(ing.id, svc.id)">点击跳转查看异常用例：{{ firstSvcFault(ing.id, svc.id)?.case_id }}</title>
            </line>
          </g>
        </g>

        <!-- Role nodes -->
        <g v-for="r in roles" :key="'n-' + r.id">
          <rect x="34" :y="r.y" width="204" height="52" rx="8" fill="#ffffff" stroke="#3b2820" stroke-width="1.3" />
          <text x="46" :y="r.y + 22" font-size="13" font-weight="700" fill="#261c18">{{ r.label }}</text>
          <text x="46" :y="r.y + 40" font-size="10.5" fill="#63534b" font-family="monospace">{{ r.sub }}</text>
        </g>

        <!-- Ingress nodes -->
        <g v-for="ing in ingresses" :key="'i-' + ing.id">
          <rect x="375" :y="ing.y" width="230" height="54" rx="8" fill="#ffffff" stroke="#a84314" stroke-width="1.6" />
          <text x="389" :y="ing.y + 23" font-size="13" font-weight="700" fill="#7c320a">{{ ing.label }}</text>
          <text x="389" :y="ing.y + 41" font-size="10.5" fill="#63534b" font-family="monospace">{{ ing.sub }}</text>
        </g>

        <!-- Service nodes -->
        <g
          v-for="svc in services"
          :key="'s-' + svc.id"
          :style="{ cursor: firstServiceNodeFault(svc.id) ? 'pointer' : 'default' }"
          @click="jumpToFault(firstServiceNodeFault(svc.id))"
        >
          <title v-if="firstServiceNodeFault(svc.id)">点击跳转至差分矩阵并锁定异常用例：{{ firstServiceNodeFault(svc.id)?.case_id }}</title>
          <rect
            x="740" :y="svc.y" width="204" height="52" rx="8"
            :fill="firstServiceNodeFault(svc.id) ? '#fceceb' : '#ffffff'"
            :stroke="firstServiceNodeFault(svc.id) ? '#9e1f1f' : '#3b2820'"
            :stroke-width="firstServiceNodeFault(svc.id) ? 2.2 : 1.5"
          />
          <text x="752" :y="svc.y + 22" font-size="13" font-weight="700" fill="#261c18">{{ svc.label }}</text>
          <text x="752" :y="svc.y + 40" font-size="10.5" fill="#63534b">
            {{ firstServiceNodeFault(svc.id) ? `${svc.sub} · 点击定位异常` : svc.sub }}
          </text>
        </g>
      </svg>

      <div v-if="deviations.length" style="margin-top: 14px;">
        <div style="font-size: 13px; font-weight: 700; margin-bottom: 8px;">当前场景检出的策略偏差（共 {{ deviations.length }} 项，点击任意项跳转证据详情）</div>
        <div style="display: flex; flex-wrap: wrap; gap: 8px;">
          <button
            v-for="d in deviations"
            :key="d.case_id"
            class="pill"
            :class="diffBadge(d.diff_status).cls"
            style="cursor: pointer; border: none;"
            @click="jumpToFault(d)"
          >
            {{ diffBadge(d.diff_status).sym }} {{ d.case_id }} (E={{ d.expected }} · P={{ d.predicted }} · O={{ d.observed }})
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

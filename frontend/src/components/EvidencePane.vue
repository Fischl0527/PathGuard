<script setup>
import { computed } from 'vue'
import { diffBadge, layerLabel } from '../api'

const props = defineProps({
  record: { type: Object, default: null },
  diagnosis: { type: Object, default: null },
  counterHits: { type: Array, default: () => [] },
  serviceBinds: { type: Object, default: () => ({}) }
})

const SVC_PORTS = {
  public: ['8081', '8091'],
  backend: ['8082', '8092'],
  admin: ['8083', '8093']
}

const prioritizedCounterHits = computed(() => {
  const unique = new Map()
  for (const h of props.counterHits || []) {
    const key = `${h.node}:${h.index}:${h.raw}`
    if (!unique.has(key) || !h.chain?.includes('.')) unique.set(key, h)
  }
  const hits = [...unique.values()]
  if (!hits.length) return []
  const rec = props.record
  if (!rec) {
    return hits.slice(0, 6).map(h => ({ ...h, matched: false }))
  }
  const ports = SVC_PORTS[rec.service_id] || []
  const fam = rec.ip_family
  const ingress = rec.ingress

  const scored = hits.map(h => {
    const raw = String(h.raw || '')
    const chain = String(h.chain || '')
    let score = 0
    const portHit = ports.some(p => raw.includes(p))
    if (portHit) score += 4
    if (fam === 'ipv6' && (raw.includes('ip6') || raw.includes('icmpv6') || raw.includes('fd42:'))) score += 2
    if (fam === 'ipv4' && (raw.includes('ip saddr') || raw.includes('10.240.'))) score += 2
    if (ingress === 'direct_ip' && (chain === 'prerouting' || chain === 'postrouting' || h.node === 'origin')) score += 1
    if (ingress === 'proxy_overlay' && h.node === 'edge') score += 1
    return { ...h, _score: score, matched: portHit || (fam === 'ipv6' && raw.includes('icmpv6')) }
  })

  scored.sort((a, b) => (b._score - a._score) || (b.delta_packets - a.delta_packets))
  const exact = scored.filter(x => x.matched)
  const rest = scored.filter(x => !x.matched).slice(0, Math.max(2, 6 - exact.length))
  return [...exact, ...rest]
})
</script>

<template>
  <div class="panel" style="position: sticky; top: 72px;">
    <div class="panel-head">
      <h3 class="panel-title">跨层证据关联与定位面板</h3>
      <span v-if="record" class="pill" :class="diffBadge(record.diff_status).cls">
        {{ diffBadge(record.diff_status).sym }} {{ diffBadge(record.diff_status).label }}
      </span>
    </div>

    <div v-if="!record" style="padding: 28px 12px; text-align: center; color: var(--ink-muted);">
      点击左侧任意单元格，查看对应 <span class="mono">request_id</span> 的客户端阶段状态、服务端日志、nftables 规则计数增量与候选故障层级。
    </div>

    <div v-else style="display: flex; flex-direction: column; gap: 12px;">
      <div style="background: var(--paper-soft); padding: 10px 12px; border-radius: 8px; border: 1px solid var(--line);">
        <div class="mono" style="font-weight: 700; color: var(--teal-dark);">{{ record.case_id }}</div>
        <div class="mono" style="font-size: 11px; color: var(--ink-muted); margin-top: 3px;">
          request_id={{ record.request_id }} · 耗时={{ record.duration_ms }}ms
        </div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap; margin-top: 8px;">
          <span class="pill st-unk">意图 E={{ record.expected }}</span>
          <span class="pill st-unk">推断 P={{ record.predicted }}</span>
          <span class="pill" :class="diffBadge(record.diff_status).cls">实测 O={{ record.observed }}</span>
        </div>
      </div>

      <div>
        <div style="font-size: 12px; font-weight: 700; margin-bottom: 4px;">1. 客户端与服务端日志关联</div>
        <table>
          <tbody>
            <tr><td>TCP / TLS 状态</td><td class="mono">{{ record.tcp_status }} / {{ record.tls_status }}</td></tr>
            <tr><td>HTTP 状态 / 响应服务 ID</td><td class="mono">{{ record.http_status ?? '-' }} / {{ record.response_service_id ?? '-' }}</td></tr>
            <tr><td>服务端源站日志命中</td><td class="mono">{{ record.server_log_hit ? 'YES (已穿透抵达源站)' : 'NO (未抵达源站)' }}</td></tr>
            <tr><td>静态推断依据</td><td class="mono">{{ record.notes || '-' }}</td></tr>
            <tr><td>服务监听绑定</td><td class="mono">{{ serviceBinds[record.service_id] || '::' }}</td></tr>
          </tbody>
        </table>
      </div>

      <div v-if="diagnosis">
        <div style="font-size: 12px; font-weight: 700; margin-bottom: 4px;">2. 证据辅助候选故障层级排序</div>
        <div v-if="diagnosis.abstained" class="mono" style="color: var(--ink-muted); font-size: 12px;">
          当前状态无异常或证据不足，诊断引擎保守弃权。
        </div>
        <div v-else style="display: flex; flex-direction: column; gap: 6px;">
          <div v-if="diagnosis.predicted_layers?.length > 1" style="display: flex; gap: 6px; flex-wrap: wrap; align-items: center;">
            <span style="font-size: 11px; color: var(--ink-muted);">复合多故障归因：</span>
            <span v-for="ly in diagnosis.predicted_layers" :key="ly" class="pill st-bypass">{{ layerLabel(ly) }}</span>
          </div>
          <div
            v-for="(c, i) in diagnosis.candidates.slice(0, 3)"
            :key="c.layer"
            style="padding: 7px 10px; border-radius: 7px; border: 1px solid var(--line); background: var(--paper-soft);"
          >
            <div style="display: flex; justify-content: space-between;">
              <strong>#{{ i + 1 }} {{ layerLabel(c.layer) }}</strong>
              <span class="mono" style="color: var(--teal-dark);">score={{ c.score.toFixed(1) }}</span>
            </div>
            <div class="mono" style="font-size: 11px; color: var(--ink-muted); margin-top: 2px;">
              {{ c.reasons.join(' · ') }}
            </div>
          </div>
        </div>
      </div>

      <div v-if="prioritizedCounterHits.length">
        <div style="font-size: 12px; font-weight: 700; margin-bottom: 4px;">
          3. nftables 规则计数增量（优先匹配 {{ record.service_id }} / {{ record.ip_family.toUpperCase() }}）
        </div>
        <pre class="code-box">{{ prioritizedCounterHits.map(h => `${h.matched ? '[精确匹配] ' : '           '}[${h.node}:${h.chain}#${h.index}] +${h.delta_packets} pkts | ${h.raw}`).join('\n') }}</pre>
      </div>

      <div v-if="diagnosis?.fix_suggestion">
        <div style="font-size: 12px; font-weight: 700; margin-bottom: 4px;">4. 隔离修复建议与配置差异</div>
        <div style="font-size: 12px; color: var(--ink); margin-bottom: 6px;">{{ diagnosis.fix_suggestion }}</div>
        <pre v-if="diagnosis.fix_diff" class="code-box">{{ diagnosis.fix_diff }}</pre>
      </div>
    </div>
  </div>
</template>

export async function apiGet(url) {
  const res = await fetch(url)
  if (!res.ok) {
    const txt = await res.text()
    throw new Error(`HTTP ${res.status}: ${txt.slice(0, 180)}`)
  }
  return res.json()
}

export function diffBadge(diffStatus) {
  switch (diffStatus) {
    case 'CONFORMANT':
      return { cls: 'st-ok', sym: '✓', label: 'CONFORMANT' }
    case 'INTENT_LEAK':
      return { cls: 'st-leak', sym: '✕', label: 'LEAK' }
    case 'RUNTIME_BYPASS':
      return { cls: 'st-bypass', sym: '⚡', label: 'BYPASS' }
    case 'INTENT_FALSE_DENY':
      return { cls: 'st-fdeny', sym: '⊘', label: 'FALSE DENY' }
    case 'WRONG_SERVICE':
      return { cls: 'st-wrong', sym: '⇄', label: 'WRONG SVC' }
    case 'MODEL_GAP':
      return { cls: 'st-unk', sym: '△', label: 'MODEL GAP' }
    default:
      return { cls: 'st-unk', sym: '?', label: 'UNKNOWN' }
  }
}

export function layerLabel(layer) {
  const map = {
    firewall_ipv6_policy: 'IPv6 防火墙策略层',
    firewall_ipv4_policy: 'IPv4 防火墙策略层',
    firewall_rule_order: '防火墙规则顺序冲突',
    nat_forward_bypass: 'NAT DNAT / Forward 旁路层',
    reverse_proxy_config: '反向代理配置层 (Nginx)',
    service_binding: '服务监听绑定层',
    none: '无异常 (控制组)'
  }
  return map[layer] || layer
}

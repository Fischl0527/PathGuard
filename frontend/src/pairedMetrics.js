// A missing measurement is distinct from a measured zero.
export function positiveCount(value) {
  return Number.isSafeInteger(value) && value > 0
}

function validCount(value, total) {
  return Number.isSafeInteger(value) && value >= 0 && value <= total
}

function validPercent(value) {
  return Number.isFinite(value) && value >= 0 && value <= 100
}

export function readPairedPlan(plan) {
  if (!positiveCount(plan?.distinct_paired_solutions) ||
      !validCount(plan.paired_exact_18_count, plan.distinct_paired_solutions) ||
      !positiveCount(plan.paired_minimum) || !positiveCount(plan.augmented_plan_size) ||
      !positiveCount(plan.original_solutions) ||
      !validCount(plan.augmented_exact_18_count, plan.original_solutions) ||
      !validPercent(plan.paired_restore_pct) || !validPercent(plan.single_addition_restore_pct)) {
    return null
  }
  return plan
}

export function readMasking(section) {
  const trials = section?.trials
  const exact = section?.strategies?.ingress_service?.exact
  const comparison = section?.ingress_service_vs_full40
  const sets = comparison?.predicted_layer_set_disagreements
  const order = comparison?.top1_order_disagreements
  const hits = comparison?.top1_hit_disagreements
  const reduction = comparison?.request_reduction_pct
  if (!positiveCount(trials) || ![exact, sets, order, hits].every(n => validCount(n, trials)) ||
      !Number.isFinite(reduction) || reduction > 100) {
    return null
  }
  // A different first choice can still identify another true layer.
  return { trials, exact, sets, order, hits, reduction, hasIssue: sets > 0 || hits > 0 }
}

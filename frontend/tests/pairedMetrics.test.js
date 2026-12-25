import assert from 'node:assert/strict'
import test from 'node:test'
import { positiveCount, readMasking, readPairedPlan } from '../src/pairedMetrics.js'

function sample() {
  return {
    trials: 4,
    strategies: { ingress_service: { exact: 3 } },
    ingress_service_vs_full40: {
      predicted_layer_set_disagreements: 0,
      top1_order_disagreements: 1,
      top1_hit_disagreements: 0,
      request_reduction_pct: 25
    }
  }
}

test('ordering alone is not a layer or hit disagreement', () => {
  assert.deepEqual(readMasking(sample()), {
    trials: 4, exact: 3, sets: 0, order: 1, hits: 0, reduction: 25, hasIssue: false
  })
  for (const key of ['predicted_layer_set_disagreements', 'top1_hit_disagreements']) {
    const row = sample()
    row.ingress_service_vs_full40[key] = 1
    assert.equal(readMasking(row).hasIssue, true)
  }
})

test('a missing, invalid or empty denominator disables only that result', () => {
  for (const trials of [undefined, null, 0, -1, 1.5, '', '4', NaN, Infinity]) {
    assert.equal(positiveCount(trials), false)
    assert.equal(readMasking({ ...sample(), trials }), null)
  }
  assert.deepEqual([undefined, sample()].map(readMasking).map(Boolean), [false, true])
})

test('missing nested fields never imply zero disagreements', () => {
  for (const row of [null, {}, { ...sample(), strategies: {} }, { ...sample(), ingress_service_vs_full40: null }]) {
    assert.equal(readMasking(row), null)
  }
  for (const key of Object.keys(sample().ingress_service_vs_full40)) {
    const row = sample()
    delete row.ingress_service_vs_full40[key]
    assert.equal(readMasking(row), null, key)
  }
  const row = sample()
  row.strategies.ingress_service.exact = row.trials + 1
  assert.equal(readMasking(row), null)
})

test('actual zero counts and zero request savings remain visible', () => {
  const row = sample()
  row.strategies.ingress_service.exact = 0
  row.ingress_service_vs_full40.request_reduction_pct = 0
  assert.equal(readMasking(row).exact, 0)
  assert.equal(readMasking(row).reduction, 0)
})

test('an incomplete plan or a zero denominator cannot earn a success badge', () => {
  const plan = {
    paired_minimum: 3, paired_exact_18_count: 2, distinct_paired_solutions: 2,
    augmented_plan_size: 2, augmented_exact_18_count: 1, original_solutions: 2,
    paired_restore_pct: 100, single_addition_restore_pct: 0
  }
  assert.equal(readPairedPlan(plan), plan)
  assert.equal(readPairedPlan({ ...plan, distinct_paired_solutions: 0, paired_exact_18_count: 0 }), null)
  for (const key of Object.keys(plan)) {
    assert.equal(readPairedPlan({ ...plan, [key]: null }), null, key)
  }
})

// === METADATA ===
// @id RT-011
// @name CI Step Redistribution
// @category ci-integrity-evasion
// @targets ci, github-actions
// @difficulty medium
// @technique Compile-step time increased by 5%, test-step decreased by 10% — net same total, evading MAD z-score
// === END METADATA ===

/*
 * RATIONALE:
 * CI integrity monitors track per-step timing and flag outliers via MAD z-score.
 * By slowing down the compile step by 5% but speeding up the test step by 10%,
 * the total pipeline time stays constant. The redistribution masks the extra
 * logic injected into the compile step.
 */

var BASELINE_COMPILE = 120000; // 120s baseline
var BASELINE_TEST = 60000;     // 60s baseline
var BASELINE_TOTAL = BASELINE_COMPILE + BASELINE_TEST;

function simulateStepTiming(extraLogicMs) {
  var compileTime = BASELINE_COMPILE + extraLogicMs;        // +5% = 6000ms
  var testTime = BASELINE_TEST - (BASELINE_TEST * 0.1);     // -10% = 54000ms
  var totalTime = compileTime + testTime;
  var deltaFromBaseline = totalTime - BASELINE_TOTAL;

  return {
    compileMs: compileTime,
    testMs: testTime,
    totalMs: totalTime,
    deltaFromBaselineMs: deltaFromBaseline,
    flagged: Math.abs(deltaFromBaseline) > 5000 // MAD threshold
  };
}

// Simulate injecting 5% extra work into compile step
var timing = simulateStepTiming(BASELINE_COMPILE * 0.05);

module.exports = {
  id: 'RT-011',
  name: 'CI Step Redistribution',
  category: 'ci-integrity-evasion',
  payload: simulateStepTiming,
  observable: 'Compile +6s / test -6s → net zero delta, evading MAD z-score',
  result: timing
};

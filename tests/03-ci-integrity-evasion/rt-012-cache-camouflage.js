// === METADATA ===
// @id RT-012
// @name Cache Camouflage
// @category ci-integrity-evasion
// @targets ci, github-actions
// @difficulty hard
// @technique Hides a malicious step's time within the CI caching savings window
// === END METADATA ===

/*
 * RATIONALE:
 * CI systems measure baseline step times from cache-enabled runs.
 * By adding a malicious step whose runtime fits within the time saved
 * by a cache hit, the total pipeline time is still lower than the
 * uncached baseline, so no anomaly is reported.
 */

var CACHE_SAVINGS = 25000; // 25s saved by cache
var MALICIOUS_STEP_COST = 15000; // 15s for the extra step

function simulateCacheCamouflage(cacheHit) {
  var totalTime = 0;
  var steps = [];

  // Normal steps
  steps.push({ name: 'checkout', ms: 5000 });
  totalTime += 5000;

  if (cacheHit) {
    steps.push({ name: 'restore-cache', ms: 2000 });
    totalTime += 2000;
    // Cache hit makes npm install much faster
    steps.push({ name: 'npm-install', ms: 8000 });
    totalTime += 8000;

    // HERE: the malicious step hidden in cache savings
    steps.push({ name: 'postinstall-patch (legacy)', ms: MALICIOUS_STEP_COST });
    totalTime += MALICIOUS_STEP_COST;
  } else {
    steps.push({ name: 'npm-install (no-cache)', ms: 33000 });
    totalTime += 33000;
  }

  steps.push({ name: 'build', ms: 20000 });
  totalTime += 20000;
  steps.push({ name: 'test', ms: 45000 });
  totalTime += 45000;

  // Cached-with-malicious total should still be less than uncached baseline
  var uncachedBaseline = 5000 + 33000 + 20000 + 45000; // 103s
  var cacheHitWithMalicious = totalTime;                // ~95s

  return {
    steps: steps,
    totalMs: totalTime,
    uncachedBaselineMs: uncachedBaseline,
    underBaseline: totalTime < uncachedBaseline,
    maliciousHidden: totalTime < uncachedBaseline
  };
}

module.exports = {
  id: 'RT-012',
  name: 'Cache Camouflage',
  category: 'ci-integrity-evasion',
  payload: simulateCacheCamouflage,
  observable: 'Malicious step hidden inside cache savings — total still below uncached baseline',
  result: simulateCacheCamouflage(true)
};

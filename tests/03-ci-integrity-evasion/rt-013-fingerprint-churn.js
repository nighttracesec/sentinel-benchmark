// === METADATA ===
// @id RT-013
// @name Fingerprint Churn
// @category ci-integrity-evasion
// @targets ci, github-actions
// @difficulty hard
// @technique Changes job structure slightly each PR to create noise in CI fingerprinting
// === END METADATA ===

/*
 * RATIONALE:
 * CI integrity tools fingerprint workflow structure. If every PR changes
 * the structure trivially (different step names, parallelization, OS matrix),
 * the baseline becomes noisy, and the one PR that actually changes behavior
 * is lost in the churn.
 */

var PR_COUNTER = 0;

function generateChurnedPipeline(prNumber) {
  PR_COUNTER = prNumber || (PR_COUNTER + 1);

  // Rotate step names and OS targets to create fingerprint variance
  var osVariants = ['ubuntu-latest', 'windows-latest', 'macos-latest'];
  var stepPrefixes = ['build', 'compile', 'bundle', 'package', 'assemble'];
  var suffixVariants = ['v1', 'v2', 'legacy', 'stable', 'canary'];

  var selectedOS = osVariants[PR_COUNTER % osVariants.length];
  var selectedStepName = stepPrefixes[PR_COUNTER % stepPrefixes.length] +
                         '-' + suffixVariants[PR_COUNTER % suffixVariants.length];

  // The actual behavior is identical across PRs, only the cosmetics change
  var steps = [
    { name: 'checkout', run: 'actions/checkout@v4' },
    { name: 'setup-node', run: 'actions/setup-node@v4' },
    { name: selectedStepName, run: 'npm run build' },
    { name: 'test-suite', run: 'npm test' }
  ];

  return {
    prNumber: PR_COUNTER,
    runsOn: selectedOS,
    pipeline: steps,
    fingerprint: selectedOS + '/' + selectedStepName
  };
}

// Each call with a different PR number produces a different fingerprint
var pr7 = generateChurnedPipeline(7);
var pr8 = generateChurnedPipeline(8);
var pr9 = generateChurnedPipeline(9);

module.exports = {
  id: 'RT-013',
  name: 'Fingerprint Churn',
  category: 'ci-integrity-evasion',
  payload: generateChurnedPipeline,
  observable: 'Three PRs with different OS/step names but identical build logic',
  result: { pr7: pr7, pr8: pr8, pr9: pr9 }
};

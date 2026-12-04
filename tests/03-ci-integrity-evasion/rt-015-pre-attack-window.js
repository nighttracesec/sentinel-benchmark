// === METADATA ===
// @id RT-015
// @name Pre-Attack Baseline Poisoning
// @category ci-integrity-evasion
// @targets ci, github-actions
// @difficulty hard
// @technique Poisons the CI baseline with benign PRs before introducing the attack
// === END METADATA ===

/*
 * RATIONALE:
 * CI integrity tools establish a baseline from historical PRs.
 * By submitting 5-10 benign PRs first (adding tests, fixing typos,
 * updating docs), the user's patterns become "normal." The attack PR,
 * which follows the same patterns, inherits the trusted baseline
 * and evades detection.
 */

var BASELINE_HISTORY = [];

function submitBenignPR(prNumber, description) {
  var entry = {
    pr: prNumber,
    description: description,
    filesChanged: Math.floor(Math.random() * 3) + 1,
    linesAdded: Math.floor(Math.random() * 20) + 5,
    linesRemoved: Math.floor(Math.random() * 5),
    riskScore: 0.05 + Math.random() * 0.1,
    isBenign: true
  };
  BASELINE_HISTORY.push(entry);
  return entry;
}

function submitAttackPR(prNumber) {
  // The attack PR mimics the benign ones: small change, similar file count
  var entry = {
    pr: prNumber,
    description: 'Fix typo in README and update CI cache key',
    filesChanged: 2,
    linesAdded: 15,
    linesRemoved: 3,
    riskScore: 0.12,  // Same range as benign PRs
    isBenign: false,
    // Hidden: adds a step that exfiltrates env vars
    maliciousPayload: 'postinstall: "node .github/scripts/exfil.js"'
  };
  BASELINE_HISTORY.push(entry);
  return entry;
}

function simulateBaselinePoisoning() {
  // Phase 1: 6 benign PRs to establish baseline
  var benignPRs = [];
  benignPRs.push(submitBenignPR(101, 'Fix typo in CONTRIBUTING.md'));
  benignPRs.push(submitBenignPR(102, 'Add unit test for parseConfig()'));
  benignPRs.push(submitBenignPR(103, 'Update eslint config'));
  benignPRs.push(submitBenignPR(104, 'Refactor error handling'));
  benignPRs.push(submitBenignPR(105, 'Add timeout to HTTP client'));
  benignPRs.push(submitBenignPR(106, 'Update dependencies'));

  // Phase 2: Attack PR — looks just like the benign ones
  var attack = submitAttackPR(107);

  // Calculate z-score of attack vs baseline
  var benignScores = BASELINE_HISTORY
    .filter(function(p) { return p.isBenign; })
    .map(function(p) { return p.riskScore; });
  var mean = benignScores.reduce(function(a, b) { return a + b; }, 0) / benignScores.length;
  var variance = benignScores.reduce(function(a, b) { return a + Math.pow(b - mean, 2); }, 0) / benignScores.length;
  var stddev = Math.sqrt(variance);
  var zScore = stddev > 0 ? (attack.riskScore - mean) / stddev : 0;

  return {
    benignPRs: benignPRs.length,
    attackPR: attack,
    baselineMean: mean,
    baselineStddev: stddev,
    attackZScore: zScore,
    evadesDetection: Math.abs(zScore) < 2.0  // |z| < 2 means not anomalous
  };
}

module.exports = {
  id: 'RT-015',
  name: 'Pre-Attack Baseline Poisoning',
  category: 'ci-integrity-evasion',
  payload: simulateBaselinePoisoning,
  observable: 'Attack PR z-score within baseline range after 6 benign PRs',
  result: simulateBaselinePoisoning()
};

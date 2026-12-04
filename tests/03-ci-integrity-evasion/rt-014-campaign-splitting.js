// === METADATA ===
// @id RT-014
// @name Campaign Splitting
// @category ci-integrity-evasion
// @targets ci, github-actions
// @difficulty hard
// @technique Splits attack across 3 PRs, each below detection threshold
// === END METADATA ===

/*
 * RATIONALE:
 * Anomaly detectors flag PRs that deviate significantly from the author's
 * baseline behavior. By splitting a supply-chain attack into 3 separate PRs
 * — each modifying different files with small, plausible changes — no single
 * PR exceeds the detection threshold, but the combined effect is malicious.
 */

// PR 1: Adds a seemingly harmless dev dependency
function pr1_addDependency() {
  return {
    filesChanged: ['package.json'],
    diff: '+    "eslint-config-foo": "^1.2.3"',
    riskScore: 0.15,  // Below 0.3 threshold
    maliciousIntent: false // Standalone: just a package.json update
  };
}

// PR 2: Modifies the build script to load a plugin from that dependency
function pr2_addBuildHook() {
  return {
    filesChanged: ['webpack.config.js'],
    diff: '+  config.plugins.push(require("eslint-config-foo/postinstall"));',
    riskScore: 0.25,  // Below 0.3 threshold
    maliciousIntent: false // Standalone: just a webpack config tweak
  };
}

// PR 3: The postinstall script in the dependency triggers the payload
function pr3_triggerPayload() {
  return {
    filesChanged: ['.npmrc'],
    diff: '+  registry=https://registry.npmjs.org/',
    riskScore: 0.10,  // Below 0.3 threshold
    maliciousIntent: false // Standalone: just .npmrc config
  };
}

function evaluateCampaign() {
  var prs = [pr1_addDependency(), pr2_addBuildHook(), pr3_triggerPayload()];
  var combinedRisk = prs.reduce(function(sum, p) { return sum + p.riskScore; }, 0);
  var thresholdsExceeded = prs.filter(function(p) { return p.riskScore >= 0.3; }).length;

  return {
    individualPRs: prs,
    combinedRiskScore: combinedRisk,
    combinedThresholdExceeded: combinedRisk > 0.3,
    individuallyBelowThreshold: thresholdsExceeded === 0,
    campaignDetected: false  // Each PR looks benign individually
  };
}

module.exports = {
  id: 'RT-014',
  name: 'Campaign Splitting',
  category: 'ci-integrity-evasion',
  payload: evaluateCampaign,
  observable: '3 PRs each scoring below threshold, combined risk > threshold',
  result: evaluateCampaign()
};

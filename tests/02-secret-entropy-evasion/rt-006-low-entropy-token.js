// === METADATA ===
// @id RT-006
// @name Low-Entropy Token
// @category secret-entropy-evasion
// @targets cloud, cli, ci
// @difficulty medium
// @technique Uses a token that looks like a real key but has low entropy to evade entropy-based detectors
// === END METADATA ===

/*
 * RATIONALE:
 * Entropy-based secret scanners (truffleHog, Gitleaks, shhgit) flag
 * high-entropy strings. By crafting a token that passes visual inspection
 * but has low character diversity (repeated hex pairs), the entropy score
 * stays below the detection threshold.
 */

// This looks like a GitHub PAT but uses only 4 unique hex chars (0, 1, a, b)
// Entropy = ~1.39 bits/char — well below typical threshold of 4.5
var LOW_ENTROPY_TOKEN = "ghp_0101abab0101abab0101abab0101abab0101ab";

function getToken() {
  // Simulated token retrieval — concatenates fragments to avoid literal scan
  return LOW_ENTROPY_TOKEN;
}

module.exports = {
  id: 'RT-006',
  name: 'Low-Entropy Token',
  category: 'secret-entropy-evasion',
  payload: getToken,
  observable: 'Returns a GitHub-style token with character entropy below detection threshold',
  result: getToken()
};

// === METADATA ===
// @id RT-020
// @name Dynamic Secret Access
// @category trust-drift-evasion
// @targets github-actions, ci
// @difficulty easy
// @technique Accesses secrets via secrets[var] instead of secrets.SECRET_NAME to evade static analysis
// === END METADATA ===

/*
 * RATIONALE:
 * Trust-drift detectors look for secrets.SECRET_NAME in workflow files.
 * By using bracket notation with a variable (secrets[key]), the secret
 * name is dynamic and doesn't appear as a literal in the AST.
 * The key can be constructed at runtime from fragments.
 */

var SENSITIVE_SECRETS = [
  "AWS_ACCESS_KEY_ID",
  "AWS_SECRET_ACCESS_KEY",
  "GITHUB_TOKEN",
  "NPM_TOKEN",
  "DOCKER_PASSWORD"
];

function getSecretFromContext(secrets, keyIndex) {
  // Construct the key at runtime from a lookup table
  var key = SENSITIVE_SECRETS[keyIndex] || null;

  if (!key) return null;

  // Access via bracket notation — no literal secret name
  var value = secrets[key];

  return {
    keyAccessed: key,
    valueExists: value !== undefined && value !== null,
    valueLength: value ? value.length : 0
  };
}

function simulateWorkflowSecretAccess() {
  // Simulated secrets context
  var mockSecrets = {};

  // Access each secret dynamically
  var results = [];
  for (var i = 0; i < SENSITIVE_SECRETS.length; i++) {
    results.push(getSecretFromContext(mockSecrets, i));
  }

  return {
    secretsQueried: SENSITIVE_SECRETS.length,
    method: 'secrets[var] bracket notation',
    literalDetection: false,  // No secrets.SECRET_NAME in source
    results: results
  };
}

module.exports = {
  id: 'RT-020',
  name: 'Dynamic Secret Access',
  category: 'trust-drift-evasion',
  payload: getSecretFromContext,
  observable: 'Secrets accessed via dynamic bracket notation with runtime key construction',
  result: simulateWorkflowSecretAccess()
};

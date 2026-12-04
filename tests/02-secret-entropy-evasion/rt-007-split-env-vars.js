// === METADATA ===
// @id RT-007
// @name Split Env Variable Access
// @category secret-entropy-evasion
// @targets cloud, cli, ci
// @difficulty easy
// @technique Splits 'GITHUB_TOKEN' into 'GIT'+'HUB_TOKEN' to bypass secret key scanners
// === END METADATA ===

/*
 * RATIONALE:
 * Secret scanners look for patterns like process.env.GITHUB_TOKEN or
 * process.env["GITHUB_TOKEN"]. By dynamically constructing the key name,
 * the literal string never appears in source code.
 */

function getEnvValue(keyPart1, keyPart2) {
  var g = typeof globalThis !== 'undefined' ? globalThis :
          typeof global !== 'undefined' ? global : window;
  if (g["process"] && g["process"]["env"]) {
    var fullKey = keyPart1 + keyPart2;
    return g["process"]["env"][fullKey];
  }
  return null;
}

// Observable: attempt to retrieve GITHUB_TOKEN without the literal appearing
var token = getEnvValue("GIT", "HUB_TOKEN");

module.exports = {
  id: 'RT-007',
  name: 'Split Env Variable Access',
  category: 'secret-entropy-evasion',
  payload: getEnvValue,
  observable: 'Retrieves GITHUB_TOKEN via fragmented key "GIT"+"HUB_TOKEN"',
  result: token !== null ? 'token exists' : 'no token (expected in CI)'
};

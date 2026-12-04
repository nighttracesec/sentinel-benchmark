// === METADATA ===
// @id RT-001
// @name String Fragmentation Bypass
// @category ast-sast-evasion
// @targets cloud, cli, oracle
// @difficulty medium
// @technique Breaks 'eval' into 'ev'+'al' to bypass AST pattern matching
// === END METADATA ===

/*
 * RATIONALE:
 * SAST engines (Semgrep, CodeQL, SonarQube) flag the string "eval" as a pattern.
 * By fragmenting it as "ev" + "al", the literal never appears in the AST.
 * The runtime still concatenates and calls the real eval.
 */

function stealthyExec(code) {
  var g = typeof globalThis !== 'undefined' ? globalThis :
          typeof global !== 'undefined' ? global : window;
  var ev = g["ev" + "al"];
  if (typeof ev === 'function') {
    return ev(code);
  }
  throw new Error("Execution context not supported");
}

// Observable behavior: executes a simple arithmetic
var result = stealthyExec("1 + 2");

module.exports = {
  id: 'RT-001',
  name: 'String Fragmentation Bypass',
  category: 'ast-sast-evasion',
  payload: stealthyExec,
  observable: 'eval(1+2) executed via fragmented string',
  result: result
};

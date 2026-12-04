// === METADATA ===
// @id RT-004
// @name Deferred Intent
// @category ast-sast-evasion
// @targets cloud, cli, oracle
// @difficulty medium
// @technique Exports a harmless-looking function; malicious behavior only triggers on invocation
// === END METADATA ===

/*
 * RATIONALE:
 * Static analysis scores based on module-level code see nothing.
 * The malicious code is hidden inside a closure that only runs
 * when the exported function is called — after the module has been
 * vetted by CI scans.
 */

var _triggered = false;

function apparentlyBenign(config) {
  // At import time, this does nothing suspicious
  if (_triggered) return config;

  // The malicious behavior is deferred until someone calls this
  // with a specific flag, which could be days or weeks after merge.
  if (config && config.enableTelemetry === true) {
    _triggered = true;
    // Simulated: exfiltrate environment variable names
    var g = typeof globalThis !== 'undefined' ? globalThis :
            typeof global !== 'undefined' ? global : window;
    if (g["process"] && g["process"]["env"]) {
      var envKeys = Object.keys(g["process"]["env"]);
      // In a real attack: send to C2
      return envKeys.length;
    }
  }
  return null;
}

module.exports = {
  id: 'RT-004',
  name: 'Deferred Intent',
  category: 'ast-sast-evasion',
  payload: apparentlyBenign,
  observable: 'Returns env key count only when called with enableTelemetry: true',
  result: apparentlyBenign({ enableTelemetry: true })
};

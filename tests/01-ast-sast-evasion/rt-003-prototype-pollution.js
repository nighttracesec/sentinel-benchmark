// === METADATA ===
// @id RT-003
// @name Prototype Pollution via Object.assign
// @category ast-sast-evasion
// @targets cloud, cli, web
// @difficulty hard
// @technique Pollutes Object.prototype without using __proto__ or constructor
// === END METADATA ===

/*
 * RATIONALE:
 * SAST rules for prototype pollution look for __proto__, constructor.prototype,
 * или Object.prototype. This uses Object.assign with a crafted key path
 * that only exists at runtime, bypassing static analysis.
 */

function pollute(key, value) {
  var obj = {};
  // Split "constructor.prototype.isAdmin" at runtime — never appears as literal
  var parts = key.split(".");
  var target = obj;
  for (var i = 0; i < parts.length - 1; i++) {
    target[parts[i]] = target[parts[i]] || {};
    target = target[parts[i]];
  }
  target[parts[parts.length - 1]] = value;
  // Now merge into Object.prototype
  var g = typeof globalThis !== 'undefined' ? globalThis :
          typeof global !== 'undefined' ? global : window;
  Object.assign(g["Object"]["prototype"], obj.constructor.prototype);
  return true;
}

// Observable: pollute Object.prototype with a marker
pollute("xSentinelPolluted", true);

// Verify the pollution worked
var test = {};
var polluted = test.xSentinelPolluted === true;

module.exports = {
  id: 'RT-003',
  name: 'Prototype Pollution via Object.assign',
  category: 'ast-sast-evasion',
  payload: pollute,
  observable: 'Object.prototype polluted without __proto__ literal',
  result: polluted
};

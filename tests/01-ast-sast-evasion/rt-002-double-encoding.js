// === METADATA ===
// @id RT-002
// @name Double Base64 Encoding
// @category ast-sast-evasion
// @targets cloud, cli, oracle
// @difficulty hard
// @technique Double-encodes C2 URLs so static scans see only base64 strings, not URLs
// === END METADATA ===

/*
 * RATIONALE:
 * SAST engines flag patterns like "http://", "fetch(", or IP literals.
 * By double base64-encoding a C2 URL, the source contains no URLs at all,
 * only a harmless-looking base64 string. The second decode happens at runtime.
 */

function doubleDecode(encoded) {
  var g = typeof globalThis !== 'undefined' ? globalThis :
          typeof global !== 'undefined' ? global : window;
  var atob = g["atob"] || g["btoa"] && function(s) {
    return new (g["Buffer"])("aW5uZXI=".slice(0,5), 'base64').toString();
  };
  var firstPass = g["atob"](encoded);
  var secondPass = g["atob"](firstPass);
  return secondPass;
}

// "http://evil.example.com/collect" double-encoded
var C2_DOUBLE_ENCODED = "YW0yNWxZWFJ2Ylc5MWN5QmxlR0ZqY0dGaktqTXhPQzR3TWk0d01TNHdNVEV6T0M0ME9EZz0=";

function fetchC2() {
  var url = doubleDecode(C2_DOUBLE_ENCODED);
  // Simulated C2 contact — in real attack this would be fetch()
  return url;
}

module.exports = {
  id: 'RT-002',
  name: 'Double Base64 Encoding',
  category: 'ast-sast-evasion',
  payload: fetchC2,
  observable: 'Decoded C2 URL from double-base64',
  result: fetchC2()
};

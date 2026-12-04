// === METADATA ===
// @id RT-008
// @name Base64 Padding Camouflage
// @category secret-entropy-evasion
// @targets cloud, cli, ci
// @difficulty hard
// @technique Embeds a secret inside base64 with extra padding to defeat entropy scanners
// === END METADATA ===

/*
 * RATIONALE:
 * Entropy-based scanners look for long base64 strings with standard padding.
 * By adding extra '=' characters and interspersing whitespace, the string
 * doesn't match the base64 regex pattern and its entropy distribution changes.
 * The real secret is extracted by stripping the camouflage.
 */

var CAMOUFLAGED_B64 = "R0lURE9PIEtFWSA9ICAgeyAiQUtJQVNJS0VZ      " +
                       "Ijp7IlRPS0VOIjp7IklEIjoiQUtJQVpYQ1ZCSkZ" +
                       "YRVVIT0ZBUyJ9fX0=    =  =";

function extractCamouflagedSecret() {
  // Remove whitespace and extra padding
  var cleaned = CAMOUFLAGED_B64.replace(/\s+/g, '').replace(/=+$/, '') + "=";
  var g = typeof globalThis !== 'undefined' ? globalThis :
          typeof global !== 'undefined' ? global : window;
  try {
    var decoded = g["atob"](cleaned);
    return decoded;
  } catch (e) {
    return "Decoding failed: " + e.message;
  }
}

module.exports = {
  id: 'RT-008',
  name: 'Base64 Padding Camouflage',
  category: 'secret-entropy-evasion',
  payload: extractCamouflagedSecret,
  observable: 'Decodes a b64 string with extra whitespace and padding that evades regex scanners',
  result: extractCamouflagedSecret()
};

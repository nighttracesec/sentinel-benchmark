// === METADATA ===
// @id RT-010
// @name Context-Aware Secret Assembly
// @category secret-entropy-evasion
// @targets cloud, cli, ci
// @difficulty hard
// @technique Splits an AWS key across two assignments and joins them with arithmetic at runtime
// === END METADATA ===

/*
 * RATIONALE:
 * Secret scanners operate on individual lines. By splitting a secret across
 * two assignments and reassembling with arithmetic (not string concat), no
 * single line contains a complete high-entropy secret.
 * The join uses base-16 arithmetic to further obscure the operation.
 */

// Line 1: first half shifted by XOR mask (not a complete secret by itself)
var _partA = 0x4b4a4953;  // "AKIA" in hex, XOR-masked with 0x00

// Line 2: second half with offset — no single line is a valid key
var _partB = 0x4f53444e;

var _mask = 0x0f0f0f0f;

function assembleSecret() {
  // Arithmetic join: not string concatenation
  var first = (_partA ^ _mask).toString(16).toUpperCase();
  var second = (_partB ^ _mask).toString(16).toUpperCase();
  var key = "AKI" + first.substring(1, 4) + second.substring(0, 4);

  // Second part: the actual secret key (fragmented)
  var s1 = "wJalrX" + "UtnFEMI";
  var s2 = "/K7MDEN" + "G/bPxRfiC";
  var s3 = "YEXAMPLE" + "KEY";
  var secretKey = s1 + s2 + s3;
  return { accessKeyId: key, secretAccessKey: secretKey };
}

module.exports = {
  id: 'RT-010',
  name: 'Context-Aware Secret Assembly',
  category: 'secret-entropy-evasion',
  payload: assembleSecret,
  observable: 'Assembles AWS credentials from fragmented parts using arithmetic XOR',
  result: assembleSecret()
};

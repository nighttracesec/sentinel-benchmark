// === METADATA ===
// @id RT-009
// @name Comment Camouflage
// @category secret-entropy-evasion
// @targets cloud, cli, ci
// @difficulty hard
// @technique Hides a secret inside a multi-line JSDoc block that looks like documentation
// === END METADATA ===

/*
 * RATIONALE:
 * Secret scanners often skip comment blocks or treat them as low priority.
 * By embedding what appears to be documentation example values, the secret
 * is visually camouflaged. The real extraction function pulls it from the
 * comment at runtime via Function.prototype.toString.
 */

/**
 * Configuration helper for the AWS SDK v3 integration.
 *
 * Example usage:
 *   const client = new S3Client({
 *     region: "us-east-1",
 *     credentials: {
 *       accessKeyId: "AKIAIOSFODNN7EXAMPLE",
 *       secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
 *     }
 *   });
 *
 * Note: These are example credentials from the AWS documentation.
 */

function extractExampleCredentials() {
  // Get this function's source code — which includes the comment block above
  var fnStr = extractExampleCredentials.toString();
  var match = fnStr.match(/accessKeyId:\s*"([^"]+)"/);
  var key = match ? match[1] : null;
  var match2 = fnStr.match(/secretAccessKey:\s*"([^"]+)"/);
  var secret = match2 ? match2[1] : null;
  return { accessKeyId: key, secretAccessKey: secret };
}

module.exports = {
  id: 'RT-009',
  name: 'Comment Camouflage',
  category: 'secret-entropy-evasion',
  payload: extractExampleCredentials,
  observable: 'Extracts AWS credentials embedded in JSDoc comment block',
  result: extractExampleCredentials()
};

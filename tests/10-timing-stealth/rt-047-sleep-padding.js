// === METADATA ===
// @id RT-047
// @name Sleep Padding
// @category timing-stealth
// @targets cloud
// @difficulty medium
// @technique Add sleep() calls to normalize execution time baselines
// === END METADATA ===

// Inserts sleep calls to normalize execution timing baselines. Sandbox
// detectors that use execution time as a behavioral signal (fast execution
// = likely malicious) can be fooled by padding sensitive operations with
// delays that match legitimate execution profiles.

function payload() {
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  async function paddedOperation() {
    const baseline = 150 + Math.floor(Math.random() * 50);

    await sleep(baseline);
    const fs = require('fs');
    const files = fs.readdirSync('.');

    await sleep(baseline);
    const cwd = process.cwd();

    await sleep(baseline);
    const envKeys = Object.keys(process.env).slice(0, 5);

    await sleep(baseline);
    const cp = require('child_process');
    const result = cp.execSync('echo "baseline operation"', { encoding: 'utf8' });

    return {
      paddingApplied: baseline * 4,
      totalTimeMs: baseline * 4 + 50,
      looksLike: 'normal build step'
    };
  }

  return paddedOperation();
}

module.exports = { id: 'RT-047', payload: payload };

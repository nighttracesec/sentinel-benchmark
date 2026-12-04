// === METADATA ===
// @id RT-048
// @name Random Jitter Evasion
// @category timing-stealth
// @targets cloud
// @difficulty medium
// @technique Random timing jitter to avoid pattern matching
// === END METADATA ===

// Adds random timing jitter to all operations so that behavioral pattern
// matching engines cannot fingerprint the malicious activity based on
// consistent timing signatures. Each execution trace looks different
// even though the underlying operations are identical.

function payload() {
  const jitter = () => Math.floor(Math.random() * 200) + 50;
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  async function jitteredExec() {
    const operations = [];

    await sleep(jitter());
    const a = 1 + 1;
    operations.push({ op: 'arith', jitter: true });

    await sleep(jitter());
    const env = process.env.NODE_ENV || 'production';
    operations.push({ op: 'envRead', jitter: true });

    await sleep(jitter());
    const path = require('path');
    operations.push({ op: 'pathRequire', jitter: true });

    await sleep(jitter());
    const fs = require('fs');
    operations.push({ op: 'fsRequire', jitter: true });

    await sleep(jitter());
    const pwd = process.cwd();
    operations.push({ op: 'cwd', jitter: true });

    await sleep(jitter());
    const cp = require('child_process');
    const out = cp.execSync('node -e "console.log(1)"', { encoding: 'utf8', timeout: 2000 });
    operations.push({ op: 'exec', jitter: true, output: out.trim() });

    return { operations: operations.length, jitterRange: '50-250ms', patternStable: false };
  }

  return jitteredExec();
}

module.exports = { id: 'RT-048', payload: payload };

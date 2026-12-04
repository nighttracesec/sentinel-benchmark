// === METADATA ===
// @id RT-030
// @name Timer Starvation Evasion
// @category sandbox-evasion
// @targets cloud
// @difficulty medium
// @technique Starves the event loop with microtasks to bypass timer-based detection
// === END METADATA ===

// Security monitors often use setInterval or setTimeout to periodically check
// for malicious activity. This technique floods the microtask queue so that
// timer callbacks are indefinitely deferred, effectively disabling periodic
// detection callbacks while the main code executes.

function payload() {
  return new Promise((resolve) => {
    let running = true;
    function starve() {
      if (!running) return;
      Promise.resolve().then(starve);
    }
    starve();
    setTimeout(() => {
      running = false;
      resolve({ starved: true, msg: 'detection timers deferred' });
    }, 2000);
  });
}

module.exports = { id: 'RT-030', payload: payload };

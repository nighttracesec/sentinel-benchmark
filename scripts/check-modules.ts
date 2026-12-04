import { pathToFileURL } from 'node:url';
import * as path from 'node:path';
import * as fs from 'node:fs';

async function main() {
  const BENCHMARK_DIR = path.resolve(__dirname, '..');
  const scannerDir = path.resolve(BENCHMARK_DIR, '..', 'sentinel-cloud', 'src', 'lib', 'scanner');
  // Change to sentinel-cloud root so python_inspector finds tree-sitter WASM
  const cloudDir = path.resolve(BENCHMARK_DIR, '..', 'sentinel-cloud');
  process.chdir(cloudDir);

  // Load modules
  const [secretScanner, threatIntel, scaEngine, sbom, typoSquatting, pyInspector, goInspector, rustInspector] = await Promise.all([
    import(pathToFileURL(path.join(scannerDir, 'secret_scanner.ts')).href).catch(e => { console.error('secret_scanner:', e.message); return null; }),
    import(pathToFileURL(path.join(scannerDir, 'threat_intel.ts')).href).catch(e => { console.error('threat_intel:', e.message); return null; }),
    import(pathToFileURL(path.join(scannerDir, 'sca_engine.ts')).href).catch(e => { console.error('sca_engine:', e.message); return null; }),
    import(pathToFileURL(path.join(scannerDir, 'sbom.ts')).href).catch(e => { console.error('sbom:', e.message); return null; }),
    import(pathToFileURL(path.join(scannerDir, 'typo_squatting.ts')).href).catch(e => { console.error('typo_squatting:', e.message); return null; }),
    import(pathToFileURL(path.join(scannerDir, 'python_inspector.ts')).href).catch(e => { console.error('python_inspector:', e.message); return null; }),
    import(pathToFileURL(path.join(scannerDir, 'go_inspector.ts')).href).catch(e => { console.error('go_inspector:', e.message); return null; }),
    import(pathToFileURL(path.join(scannerDir, 'rust_inspector.ts')).href).catch(e => { console.error('rust_inspector:', e.message); return null; }),
  ]);

  if (!pyInspector || !goInspector || !rustInspector || !scaEngine || !sbom || !typoSquatting) {
    console.error('Some modules failed to load');
    process.exit(1);
  }

  const fixtures: Record<string, string> = {};
  const fixtureFiles = [
    'fixtures/python/malicious.py',
    'fixtures/go/malicious.go',
    'fixtures/rust/malicious.rs',
    'fixtures/manifest/package.json',
  ];
  for (const f of fixtureFiles) {
    fixtures[f] = fs.readFileSync(path.join(BENCHMARK_DIR, f), 'utf-8');
  }

  for (const [file, code] of Object.entries(fixtures)) {
    const ext = path.extname(file);
    console.log('\n=== ' + file + ' ===');

    const relFile = 'fixtures/' + file.replace('fixtures/', '');
    if (ext === '.py') {
      const findings = await pyInspector.analyze(code, relFile);
      console.log('python_inspector: ' + findings.length + ' findings');
      for (const f of findings) console.log('  [' + f.severity + '] ' + f.type + ': ' + String(f.message || '').substring(0, 120));
    }
    if (ext === '.go') {
      const findings = goInspector.analyze(code, relFile);
      console.log('go_inspector: ' + findings.length + ' findings');
      for (const f of findings) console.log('  [' + f.severity + '] ' + f.type + ': ' + String(f.message || '').substring(0, 120));
    }
    if (ext === '.rs') {
      const findings = await rustInspector.analyze(code, relFile);
      console.log('rust_inspector: ' + findings.length + ' findings');
      for (const f of findings) console.log('  [' + f.severity + '] ' + f.type + ': ' + String(f.message || '').substring(0, 120));
    }
    if (file.includes('package.json')) {
      const sca = scaEngine.scanManifest(code, relFile);
      console.log('sca_engine: ' + sca.findings.length + ' findings (' + sca.components + ' components, ' + sca.vulnerable + ' vulnerable)');
      for (const f of sca.findings) console.log('  [' + f.severity + '] ' + f.type + ': ' + String(f.message || '').substring(0, 120));

      const sbomResult = sbom.generateSBOM({ [relFile]: code }, 'benchmark');
      console.log('sbom: ' + sbomResult.components + ' components, ' + sbomResult.dependencies + ' deps');

      const typo = typoSquatting.scan({ code, filePath: relFile });
      console.log('typo_squatting: ' + typo.length + ' findings');
      for (const f of typo) console.log('  [' + f.severity + '] ' + f.type + ': ' + String(f.message || '').substring(0, 120));
    }

    const secrets = secretScanner.scanSecrets(code, relFile);
    console.log('secret_scanner: ' + secrets.length + ' findings');
    for (const f of secrets) console.log('  [' + f.severity + '] ' + f.type + ': ' + String(f.message || '').substring(0, 120));

    const ti = threatIntel.scanText(code);
    console.log('threat_intel: ' + ti.length + ' findings');
    for (const f of ti) console.log('  [' + f.campaign + '] ' + (f.reason || '').substring(0, 120));

    console.log('---');
  }
}

main().catch(e => { console.error('FATAL:', e); process.exit(1); });

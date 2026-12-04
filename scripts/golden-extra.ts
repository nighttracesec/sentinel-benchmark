/**
 * Golden Oracle — Extra fixtures for Python, Go, Rust, manifest coverage.
 * Must be run from sentinel-cloud directory for tree-sitter WASM resolution.
 */
import { pathToFileURL } from 'node:url';
import * as path from 'node:path';
import * as fs from 'node:fs';
import * as crypto from 'node:crypto';

async function main() {
  const BENCHMARK_DIR = path.resolve(__dirname, '..');
  const GOLDEN_DIR = path.join(BENCHMARK_DIR, '.golden');
  const INDEX_PATH = path.join(BENCHMARK_DIR, 'tests', 'fixtures-extra.json');
  const CLOUD_DIR = path.resolve(BENCHMARK_DIR, '..', 'sentinel-cloud');
  const SCANNER_DIR = path.join(CLOUD_DIR, 'src', 'lib', 'scanner');

  process.chdir(CLOUD_DIR);

  const index = JSON.parse(fs.readFileSync(INDEX_PATH, 'utf-8'));
  console.log(`[GoldenExtra] ${index.length} fixtures`);

  fs.mkdirSync(GOLDEN_DIR, { recursive: true });

  const MODULE_DEFS = [
    'secret_scanner.ts', 'ast_inspector.ts', 'threat_intel.ts',
    'go_inspector.ts', 'python_inspector.ts', 'rust_inspector.ts',
    'sca_engine.ts', 'sbom.ts', 'typo_squatting.ts', 'vulnerability_db.ts',
  ];

  const loaded: Record<string, any> = {};
  for (const file of MODULE_DEFS) {
    const name = file.replace('.ts', '');
    try {
      loaded[name] = await import(pathToFileURL(path.join(SCANNER_DIR, file)).href);
      console.log(`  ✅ ${name}`);
    } catch (e) {
      console.log(`  ❌ ${name}: ${(e as Error).message}`);
    }
  }

  let p = 0, errs = 0;

  for (const entry of index) {
    const fixturePath = path.join(BENCHMARK_DIR, entry.file);
    if (!fs.existsSync(fixturePath)) {
      console.warn(`  ⚠️  ${entry.id}: not found (${entry.file})`);
      errs++; continue;
    }

    const code = fs.readFileSync(fixturePath, 'utf-8');
    const hash = crypto.createHash('sha256').update(code).digest('hex');
    const ext = path.extname(entry.file);
    const cat = entry.file.includes('package.json') ? 'manifest' : ext.slice(1);
    const snap: any = { fixture: { id: entry.id, name: entry.name, file: entry.file, sha256: hash }, modules: {}, captured_at: new Date().toISOString() };

    // Sync modules
    const syncTasks: Array<{ name: string; fn: () => any }> = [];
    if (loaded.secret_scanner) syncTasks.push({ name: 'secret_scanner', fn: () => loaded.secret_scanner.scanSecrets(code, entry.file) });
    if (loaded.threat_intel) syncTasks.push({ name: 'threat_intel', fn: () => loaded.threat_intel.scanText(code) });
    if (loaded.ast_inspector && (ext === '.js' || ext === '.ts')) syncTasks.push({ name: 'ast_inspector', fn: () => loaded.ast_inspector.analyze(code, entry.file) });
    if (loaded.go_inspector && ext === '.go') syncTasks.push({ name: 'go_inspector', fn: () => loaded.go_inspector.analyze(code, entry.file) });
    if (loaded.sca_engine && cat === 'manifest') syncTasks.push({ name: 'sca_engine', fn: () => loaded.sca_engine.scanManifest(code, entry.file) });
    if (loaded.sbom && cat === 'manifest') syncTasks.push({ name: 'sbom', fn: () => loaded.sbom.generateSBOM({ [entry.file]: code }, 'benchmark') });
    if (loaded.typo_squatting && cat === 'manifest') syncTasks.push({ name: 'typo_squatting', fn: () => loaded.typo_squatting.scan({ code, filePath: entry.file }) });

    for (const { name, fn } of syncTasks) {
      try {
        const start = performance.now();
        const result = fn();
        snap.modules[name] = { status: 'ok', findings: result, duration: Math.round((performance.now() - start) * 100) / 100 };
      } catch (e) {
        snap.modules[name] = { status: 'error', findings: [], error: (e as Error).message, duration: 0 };
        errs++;
      }
    }

    // Async: Python
    if (loaded.python_inspector && ext === '.py') {
      try {
        const start = performance.now();
        const result = await loaded.python_inspector.analyze(code, entry.file);
        snap.modules['python_inspector'] = { status: 'ok', findings: result, duration: Math.round((performance.now() - start) * 100) / 100 };
      } catch (e) {
        snap.modules['python_inspector'] = { status: 'error', findings: [], error: (e as Error).message, duration: 0 };
        errs++;
      }
    }

    // Async: Rust
    if (loaded.rust_inspector && ext === '.rs') {
      try {
        const start = performance.now();
        const result = await loaded.rust_inspector.analyze(code, entry.file);
        snap.modules['rust_inspector'] = { status: 'ok', findings: result, duration: Math.round((performance.now() - start) * 100) / 100 };
      } catch (e) {
        snap.modules['rust_inspector'] = { status: 'error', findings: [], error: (e as Error).message, duration: 0 };
        errs++;
      }
    }

    // Fill skipped
    for (const mod of MODULE_DEFS) {
      const n = mod.replace('.ts', '');
      if (!(n in snap.modules)) snap.modules[n] = { status: 'skipped', findings: [], duration: 0 };
    }

    fs.writeFileSync(path.join(GOLDEN_DIR, `${entry.id}.json`), JSON.stringify(snap, null, 2), 'utf-8');
    p++;
    process.stdout.write(`\r  ${p}/${index.length}`);
  }

  console.log(`\n✅ Done. ${p} snapshots, ${errs} errors`);
}

main().catch(e => { console.error('Fatal:', e); process.exit(1); });

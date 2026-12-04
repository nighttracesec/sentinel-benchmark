/**
 * Golden Oracle — Captures Cloud's current scanner output as regression baseline.
 * READ-ONLY w.r.t Cloud code: never modifies Cloud, only reads it.
 *
 * Usage:
 *   Dry run (3 fixtures):  npx tsx --tsconfig ../sentinel-cloud/tsconfig.json scripts/golden-oracle.ts --dry-run
 *   Full run (all 50):     npx tsx --tsconfig ../sentinel-cloud/tsconfig.json scripts/golden-oracle.ts
 *   Specific fixtures:     npx tsx --tsconfig ../sentinel-cloud/tsconfig.json scripts/golden-oracle.ts RT-001 SC-001 SU-001
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import * as crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';

const BENCHMARK_DIR = path.resolve(__dirname, '..');
const GOLDEN_DIR = path.join(BENCHMARK_DIR, '.golden');
const INDEX_PATH = path.join(BENCHMARK_DIR, 'tests', 'index.json');
const CLOUD_SCANNER_DIR = path.resolve(__dirname, '..', '..', 'sentinel-cloud', 'src', 'lib', 'scanner');

interface GoldenSnapshot {
  fixture: { id: string; name: string; file: string; sha256: string };
  modules: Record<string, { status: 'ok' | 'error' | 'skipped'; findings: unknown[]; error?: string; duration: number }>;
  captured_at: string;
}

interface TestEntry { id: string; name: string; file: string; category: string; targets: string[] }

async function loadModule(name: string) {
  const filePath = path.join(CLOUD_SCANNER_DIR, name);
  return import(pathToFileURL(filePath).href);
}

function sha256(content: string): string {
  return crypto.createHash('sha256').update(content).digest('hex');
}

function measure<T>(fn: () => T): { result: T; duration: number } {
  const start = performance.now();
  return { result: fn(), duration: Math.round((performance.now() - start) * 100) / 100 };
}

async function measureAsync<T>(fn: () => Promise<T>): Promise<{ result: T; duration: number }> {
  const start = performance.now();
  return { result: await fn(), duration: Math.round((performance.now() - start) * 100) / 100 };
}

function getFileCategory(fileName: string): 'js' | 'python' | 'go' | 'rust' | 'manifest' | 'other' {
  const base = path.basename(fileName).toLowerCase();
  if (base.endsWith('.js') || base.endsWith('.ts') || base.endsWith('.mjs') || base.endsWith('.cjs')) return 'js';
  if (base.endsWith('.py')) return 'python';
  if (base.endsWith('.go')) return 'go';
  if (base.endsWith('.rs')) return 'rust';
  if (['package.json', 'requirements.txt', 'go.mod', 'cargo.toml'].includes(base)) return 'manifest';
  return 'other';
}

async function main() {
  const index: TestEntry[] = JSON.parse(fs.readFileSync(INDEX_PATH, 'utf-8'));
  const isDryRun = process.argv.includes('--dry-run');

  // Determine which fixtures to run
  const specificIds = process.argv.filter(a => /^RT-\d{3}$/.test(a));
  let entries: TestEntry[];
  if (specificIds.length > 0) {
    entries = index.filter(e => specificIds.includes(e.id));
  } else if (isDryRun) {
    // Pick 3 diverse fixtures: one JS code, one manifest, one with secrets
    const categories = ['ast-sast-evasion', 'supply-chain', 'secret-entropy-evasion'];
    entries = [];
    for (const cat of categories) {
      const match = index.find(e => e.category === cat && !entries.some(x => x.id === e.id));
      if (match) entries.push(match);
    }
    if (entries.length < 3) entries = index.slice(0, 3);
  } else {
    entries = index;
  }

  console.log(`[GoldenOracle] Mode: ${isDryRun ? 'DRY RUN' : 'FULL'} | Fixtures: ${entries.length} (${entries.map(e => e.id).join(', ')})`);

  fs.mkdirSync(GOLDEN_DIR, { recursive: true });

  // ── Load scanner modules ──────────────────────────────────────────────────
  const MODULE_DEFS = [
    { name: 'secret_scanner', file: 'secret_scanner.ts' },
    { name: 'ast_inspector', file: 'ast_inspector.ts' },
    { name: 'threat_intel', file: 'threat_intel.ts' },
    { name: 'go_inspector', file: 'go_inspector.ts' },
    { name: 'python_inspector', file: 'python_inspector.ts' },
    { name: 'rust_inspector', file: 'rust_inspector.ts' },
    { name: 'sca_engine', file: 'sca_engine.ts' },
    { name: 'sbom', file: 'sbom.ts' },
    { name: 'typo_squatting', file: 'typo_squatting.ts' },
    { name: 'vulnerability_db', file: 'vulnerability_db.ts' },
  ];

  const loaded: Record<string, any> = {};
  const moduleErrors: string[] = [];

  for (const mod of MODULE_DEFS) {
    try {
      loaded[mod.name] = await loadModule(mod.file);
    } catch (e) {
      const msg = `${mod.name}: ${(e as Error).message}`;
      moduleErrors.push(msg);
      console.error(`  ❌ ${msg}`);
    }
  }
  console.log(`  Modules loaded: ${Object.keys(loaded).length}/${MODULE_DEFS.length}`);

  // ── Define runners per module ─────────────────────────────────────────────
  // Sync runners: { name, condition, fn }
  const syncRunners: Array<{
    name: string; condition: boolean; fn: () => unknown
  }> = [
    { name: 'secret_scanner', condition: !!(loaded.secret_scanner && entries.some(e => getFileCategory(e.file) !== 'manifest')), fn: () => { /* per-fixture */ } },
    { name: 'ast_inspector', condition: !!loaded.ast_inspector, fn: () => {} },
    { name: 'threat_intel', condition: !!loaded.threat_intel, fn: () => {} },
    { name: 'go_inspector', condition: !!loaded.go_inspector, fn: () => {} },
    { name: 'sca_engine', condition: !!loaded.sca_engine, fn: () => {} },
    { name: 'typo_squatting', condition: !!loaded.typo_squatting, fn: () => {} },
    { name: 'sbom', condition: !!loaded.sbom, fn: () => {} },
  ];
  const asyncRunners: Array<{
    name: string; condition: boolean; fn: () => Promise<unknown>
  }> = [
    { name: 'python_inspector', condition: !!loaded.python_inspector, fn: () => Promise.resolve([]) },
    { name: 'rust_inspector', condition: !!loaded.rust_inspector, fn: () => Promise.resolve([]) },
  ];

  // ── Process fixtures ─────────────────────────────────────────────────────
  const results: GoldenSnapshot[] = [];
  let p = 0, errCount = 0;

  for (const entry of entries) {
    const fixturePath = path.join(BENCHMARK_DIR, entry.file);
    if (!fs.existsSync(fixturePath)) {
      console.warn(`  ⚠️  ${entry.id}: file not found (${entry.file})`);
      errCount++; continue;
    }

    const code = fs.readFileSync(fixturePath, 'utf-8');
    const hash = sha256(code);
    const cat = getFileCategory(entry.file);
    const snapModules: GoldenSnapshot['modules'] = {};

    // ── Sync ──
    const syncTasks: Array<{ name: string; fn: () => unknown }> = [];
    if (loaded.secret_scanner && cat !== 'manifest' && cat !== 'other')
      syncTasks.push({ name: 'secret_scanner', fn: () => loaded.secret_scanner.scanSecrets(code, entry.file) });
    if (loaded.ast_inspector && cat === 'js')
      syncTasks.push({ name: 'ast_inspector', fn: () => loaded.ast_inspector.analyze(code, entry.file) });
    if (loaded.threat_intel)
      syncTasks.push({ name: 'threat_intel', fn: () => loaded.threat_intel.scanText(code) });
    if (loaded.go_inspector && cat === 'go')
      syncTasks.push({ name: 'go_inspector', fn: () => loaded.go_inspector.analyze(code, entry.file) });
    if (loaded.sca_engine && cat === 'manifest')
      syncTasks.push({ name: 'sca_engine', fn: () => loaded.sca_engine.scanManifest(code, entry.file) });
    if (loaded.typo_squatting && cat === 'manifest')
      syncTasks.push({ name: 'typo_squatting', fn: () => loaded.typo_squatting.scan({ code, filePath: entry.file }) });
    if (loaded.sbom && cat === 'manifest')
      syncTasks.push({ name: 'sbom', fn: () => loaded.sbom.generateSBOM({ [entry.file]: code }, 'benchmark') });

    for (const { name, fn } of syncTasks) {
      try {
        const { result, duration } = measure(fn);
        snapModules[name] = { status: 'ok', findings: result as unknown[], duration };
      } catch (e) {
        snapModules[name] = { status: 'error', findings: [], error: (e as Error).message, duration: 0 };
        errCount++;
      }
    }

    // ── Async ──
    const asyncTasks: Array<{ name: string; fn: () => Promise<unknown> }> = [];
    if (loaded.python_inspector && cat === 'python')
      asyncTasks.push({ name: 'python_inspector', fn: () => loaded.python_inspector.analyze(code, entry.file) });
    if (loaded.rust_inspector && cat === 'rust')
      asyncTasks.push({ name: 'rust_inspector', fn: () => loaded.rust_inspector.analyze(code, entry.file) });

    for (const { name, fn } of asyncTasks) {
      try {
        const { result, duration } = await measureAsync(fn);
        snapModules[name] = { status: 'ok', findings: result as unknown[], duration };
      } catch (e) {
        snapModules[name] = { status: 'error', findings: [], error: (e as Error).message, duration: 0 };
        errCount++;
      }
    }

    // Fill skipped for unlisted modules
    for (const mod of MODULE_DEFS) {
      if (!(mod.name in snapModules))
        snapModules[mod.name] = { status: 'skipped', findings: [], duration: 0 };
    }

    const snapshot: GoldenSnapshot = {
      fixture: { id: entry.id, name: entry.name, file: entry.file, sha256: hash },
      modules: snapModules,
      captured_at: new Date().toISOString(),
    };

    fs.writeFileSync(path.join(GOLDEN_DIR, `${entry.id}.json`), JSON.stringify(snapshot, null, 2), 'utf-8');
    results.push(snapshot);
    p++;
    process.stdout.write(`\r  ${p}/${entries.length} (${errCount} err)`);
  }
  console.log();

  // ── Stats ──
  const stats: Record<string, { ok: number; err: number; skp: number; ms: number }> = {};
  for (const r of results) {
    for (const [name, d] of Object.entries(r.modules)) {
      if (!stats[name]) stats[name] = { ok: 0, err: 0, skp: 0, ms: 0 };
      stats[name][d.status === 'ok' ? 'ok' : d.status === 'error' ? 'err' : 'skp']++;
      stats[name].ms += d.duration;
    }
  }
  console.log(`  Module stats:`);
  for (const [name, s] of Object.entries(stats).sort()) {
    const avg = s.ok > 0 ? (s.ms / s.ok).toFixed(1) : '-';
    console.log(`    ${name.padEnd(20)} ✅${s.ok} ❌${s.err} ⏭${s.skp} avg ${avg}ms`);
  }

  // ── Aggregate ──
  const aggregate = {
    captured_at: new Date().toISOString(),
    mode: isDryRun ? 'dry-run' : 'full',
    total: entries.length, processed: p, errors: errCount,
    fixtures: results.map(r => ({
      id: r.fixture.id, sha256: r.fixture.sha256,
      modules: Object.fromEntries(Object.entries(r.modules).map(([k, v]) => [k, v.status]))
    })),
    modules_loaded: Object.fromEntries(MODULE_DEFS.map(m => [m.name, !!loaded[m.name]])),
    module_load_errors: moduleErrors,
  };
  fs.writeFileSync(path.join(GOLDEN_DIR, '_aggregate.json'), JSON.stringify(aggregate, null, 2), 'utf-8');

  console.log(`  ✅ Done. Snapshots → ${GOLDEN_DIR}`);

  // ── Auto-continue dry run → full ──
  if (isDryRun && errCount === 0 && p === entries.length) {
    console.log(`\n  🔄 Dry run PASSED. Auto-continuing to full 50-fixture run...`);
    const filtered = process.argv.filter(a => a !== '--dry-run');
    const { spawn } = require('child_process');
    // Use npx tsx for the full run (same mechanism as initial launch)
    const child = spawn('npx.cmd', ['tsx', '--tsconfig', '../sentinel-cloud/tsconfig.json', 'scripts/golden-oracle.ts', ...filtered], {
      stdio: 'inherit', cwd: BENCHMARK_DIR, env: { ...process.env, GOLDEN_AUTO: '1' }
    });
    await new Promise<void>((resolve, reject) => {
      child.on('exit', (code: number) => code === 0 ? resolve() : reject(new Error(`exit ${code}`)));
      child.on('error', reject);
    });
  }
}

main().catch(e => { console.error('Fatal:', e); process.exit(1); });
